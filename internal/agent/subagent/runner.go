package subagent

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/mobley-trent/styx-agent/internal/agent"
	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/policy"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

// DefaultMaxConcurrentRuns is the concurrent-run cap (docs/specialist-subagents.md
// §5.1): at most this many subagent runs execute at once. A dispatch past the
// cap waits, first in first out, rather than failing. It bounds runs, not
// calls: the turn cap and the 40-turn run bound are independent of it.
const DefaultMaxConcurrentRuns = 4

// Subagent lifecycle detail values, carried on KindSubagent events. They
// bracket a run so the TUI can open and close its block.
const (
	// DetailStart opens a run: the event's Text is the task brief.
	DetailStart = "start"
	// DetailReport closes a successful run: the event's Text is the report.
	DetailReport = "report"
	// DetailError closes a failed run: the event's Failure is the error.
	DetailError = "error"
	// DetailCancel closes a run a gate transition cancelled: the event's
	// Failure is the reason, the transition that required it. The block's
	// header already says cancelled, so the reason is not repeated there. It
	// is a session event, never an audit record — the audit keeps the calls
	// the run made up to that point.
	DetailCancel = "cancel"
)

// Config wires a Runner. Everything the nested loop needs is inherited from
// the main session, so a subagent is governed by exactly the same policy
// engine, audit trail, operator, and container as the main loop.
type Config struct {
	// Client is the model client every run streams through.
	Client model.ModelClient
	// Registry is the session's tool registry; a run gets the preset's
	// allowlist filtered out of it (never the delegation tool).
	Registry *agent.Registry
	// Engine is the session's policy engine: the same single choke point.
	Engine *policy.Engine
	// Audit is the session's audit writer.
	Audit agent.AuditWriter
	// Options are the main loop's options (prompter, diff reviewer, plan
	// approver, emitter, clock, model, isolation). A run reuses them, so its
	// permission prompts land in the same stream with attribution.
	Options []agent.LoopOption
	// Emit publishes subagent lifecycle events on the session bus.
	Emit func(sessions.Event)
	// ExploitAllowed reports whether the active engagement's rules of
	// engagement permit exploitation (§6.3, §8.3). It gates the presets that
	// presume a foothold (exploit-dev, post-exploit): an engagement with
	// exploit_allowed: false must not dispatch either. Nil fails closed — the
	// gate is only satisfied when a caller affirmatively reports exploitation
	// is allowed.
	ExploitAllowed func() bool
	// Engagement reports the active engagement's advisory context, nil in safe
	// mode. It is the same context the main prompt's §7.4 scope summary
	// renders, so a specialist run's engagement frame and the main prompt
	// cannot disagree about what the operator authorized.
	Engagement func() *agent.EngagementContext
	// MaxConcurrentRuns overrides DefaultMaxConcurrentRuns. Zero keeps the
	// default; a fan-out wider than the cap queues rather than fails.
	MaxConcurrentRuns int
	// ModelForRole resolves the model ID a role routes to at dispatch time
	// (docs/providers-and-routing.md §4). Nil inherits the root options.
	ModelForRole func(role string) string
	// CompactorFor builds a run's compactor from the model it resolved to
	// (docs/providers-and-routing.md §4.5). Nil inherits the root compactor.
	CompactorFor func(modelID string) *agent.Compactor
}

// Runner implements agent.Dispatcher over the built-in presets (§4.2, §5.4).
// It is safe for concurrent use: each run gets a fresh sequence number per
// role, and a dispatch past the concurrent-run cap waits its turn.
type Runner struct {
	cfg   Config
	slots int
	limit *runLimiter

	seqMu sync.Mutex
	// seqs holds the highest run-id number minted or seeded per role. A run id
	// is an address within the session (docs/child-runs.md §2.3), so the
	// caller seeds these from a resumed session's log.
	seqs map[string]uint64

	mu sync.Mutex
	// runs holds the cancel cause of every dispatch that has not returned yet —
	// running or queued — so a gate transition can cancel all of them.
	runs map[string]context.CancelCauseFunc
}

// New builds a Runner.
func New(cfg Config) *Runner {
	slots := cfg.MaxConcurrentRuns
	if slots <= 0 {
		slots = DefaultMaxConcurrentRuns
	}
	return &Runner{cfg: cfg, slots: slots, limit: newRunLimiter(slots), seqs: map[string]uint64{}, runs: map[string]context.CancelCauseFunc{}}
}

// Seed sets each role's run-id sequence from the session's persisted log
// (docs/child-runs.md §2.3): the value is the highest <n> already recorded for
// that role, so the next dispatch mints <role>-<n+1>. A role absent from the
// map starts at 1. Seeding replaces the sequences; a fresh session seeds an
// empty map and mints coder-1 first.
func (r *Runner) Seed(seeds map[string]uint64) {
	r.seqMu.Lock()
	defer r.seqMu.Unlock()
	r.seqs = make(map[string]uint64, len(seeds))
	for role, n := range seeds {
		r.seqs[role] = n
	}
}

// SeedsFromEvents folds a session's persisted events into the per-role
// starting sequence a resumed session seeds its Runner with (docs/child-runs.md
// §2.3): each role maps to the highest <n> on a persisted start event. A
// malformed run id is ignored; a duplicate already in the log stays as it is,
// because the log is never rewritten and resolving an ambiguous address
// belongs to the viewer.
func SeedsFromEvents(events []sessions.Event) map[string]uint64 {
	seeds := map[string]uint64{}
	for _, ev := range events {
		if ev.Kind != sessions.KindSubagent || ev.Detail != DetailStart || ev.Subagent == "" {
			continue
		}
		idx := strings.LastIndex(ev.RunID, "-")
		if idx < 0 || ev.RunID[:idx] != ev.Subagent {
			continue
		}
		n, err := strconv.ParseUint(ev.RunID[idx+1:], 10, 64)
		if err != nil {
			continue
		}
		if n > seeds[ev.Subagent] {
			seeds[ev.Subagent] = n
		}
	}
	return seeds
}

// nextRunID mints the next run id for a role.
func (r *Runner) nextRunID(role string) string {
	r.seqMu.Lock()
	defer r.seqMu.Unlock()
	if r.seqs == nil {
		r.seqs = map[string]uint64{}
	}
	r.seqs[role]++
	return fmt.Sprintf("%s-%d", role, r.seqs[role])
}

// SetRegistry replaces the session registry a run draws its preset's allowlist
// from, so tools added mid-session (a newly authorized remote MCP server) reach
// subagent runs too.
func (r *Runner) SetRegistry(reg *agent.Registry) {
	if reg == nil {
		return
	}
	r.mu.Lock()
	r.cfg.Registry = reg
	r.mu.Unlock()
}

// registry returns the current session registry under the runner's lock.
func (r *Runner) registry() *agent.Registry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg.Registry
}

// Concurrency reports the live dispatch counts the status bar renders
// (docs/specialist-subagents.md §5.3): how many runs are executing, how many
// wait behind the cap, and the cap itself. A queued dispatch has registered but
// not yet taken a slot, so the counts never claim more than the cap is running.
func (r *Runner) Concurrency() (running, queued, capacity int) {
	running, queued = r.limit.stats()
	return running, queued, r.slots
}

// CancelAll cancels every live run, naming the gate transition that required
// it (§6.3). A waiting dispatch is cancelled before it starts, and a running
// one stops at its next boundary; its pending dispatch returns an error naming
// the transition and no state write follows.
func (r *Runner) CancelAll(reason string) {
	r.mu.Lock()
	cancels := make([]context.CancelCauseFunc, 0, len(r.runs))
	for _, cancel := range r.runs {
		cancels = append(cancels, cancel)
	}
	r.mu.Unlock()
	for _, cancel := range cancels {
		cancel(&cancelledError{reason: reason})
	}
}

// cancelledError is the cause recorded on a run context a gate transition
// cancelled. Its text names the transition, so both the session event and the
// dispatch's error carry it.
type cancelledError struct {
	reason string
}

func (e *cancelledError) Error() string { return "cancelled: " + e.reason }

// cancelled reports the gate-transition cause on a run context, if any.
func cancelled(ctx context.Context) *cancelledError {
	var cause *cancelledError
	if errors.As(context.Cause(ctx), &cause) {
		return cause
	}
	return nil
}

func (r *Runner) register(runID string, cancel context.CancelCauseFunc) {
	r.mu.Lock()
	r.runs[runID] = cancel
	r.mu.Unlock()
}

func (r *Runner) unregister(runID string) {
	r.mu.Lock()
	delete(r.runs, runID)
	r.mu.Unlock()
}

// Dispatch runs one role-preset subagent in an isolated context and returns
// its report. The run is bounded at the preset's turn limit, receives only the
// preset's allowlist, and passes every tool call through the session's policy
// engine and audit trail.
func (r *Runner) Dispatch(ctx context.Context, req agent.DispatchRequest) (string, error) {
	preset, ok := Lookup(req.Role)
	if !ok {
		return "", fmt.Errorf("subagent: unknown role %q; available roles: %s", req.Role, available())
	}

	// The run's own context carries a gate transition's cause, so the dispatch
	// can tell a cancellation from any other abort (§6.3). It is registered
	// before the cap wait: a dispatch queued behind the cap is cancelled by a
	// transition too, rather than starting under an authorization that is gone.
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	runID := r.nextRunID(preset.Name)
	r.register(runID, cancel)
	defer r.unregister(runID)

	if err := r.gate(preset); err != nil {
		return "", err
	}
	if r.cfg.Client == nil {
		return "", errors.New("subagent: no model client is configured")
	}
	registry := r.registry()
	if registry == nil {
		return "", errors.New("subagent: no tool registry is configured")
	}

	tools, err := registry.Subset(preset.Allowlist()...)
	if err != nil {
		return "", fmt.Errorf("subagent %s: %w", preset.Name, err)
	}

	systemPrompt, err := r.systemPrompt(preset)
	if err != nil {
		return "", err
	}

	// A dispatch past the cap waits, first in first out, so a fan-out wider
	// than the cap completes in waves. The wait honours the run's context, so
	// an aborted turn or a gate transition never starts a run nobody awaits.
	if err := r.limit.acquire(runCtx); err != nil {
		if transition := cancelled(runCtx); transition != nil {
			return "", fmt.Errorf("subagent %s: %w", preset.Name, transition)
		}
		return "", fmt.Errorf("subagent %s: %w", preset.Name, err)
	}
	defer r.limit.release()

	r.emit(sessions.Event{
		Kind:     sessions.KindSubagent,
		Subagent: preset.Name,
		RunID:    runID,
		Detail:   DetailStart,
		Text:     req.Task,
	})

	opts := make([]agent.LoopOption, 0, len(r.cfg.Options)+5)
	opts = append(opts, r.cfg.Options...)
	if r.cfg.ModelForRole != nil {
		route := r.cfg.ModelForRole
		opts = append(opts, agent.WithModelResolver(func() string { return route(preset.Name) }))
		if r.cfg.CompactorFor != nil {
			modelID := route(preset.Name)
			opts = append(opts, agent.WithCompactor(r.cfg.CompactorFor(modelID)))
		}
	}
	opts = append(opts, agent.WithSubagent(preset.Name), agent.WithSubagentRun(runID), agent.WithMaxTurns(preset.MaxTurns))
	loop := agent.NewLoop(r.cfg.Client, tools, r.cfg.Engine, r.cfg.Audit, systemPrompt, opts...)

	result, err := loop.Run(runCtx, nil, req.Task)
	if err != nil {
		if transition := cancelled(runCtx); transition != nil {
			r.emit(sessions.Event{
				Kind:     sessions.KindSubagent,
				Subagent: preset.Name,
				RunID:    runID,
				Detail:   DetailCancel,
				Failure:  transition.reason,
			})
			return "", fmt.Errorf("subagent %s: %w", preset.Name, transition)
		}
		r.emit(sessions.Event{
			Kind:     sessions.KindSubagent,
			Subagent: preset.Name,
			RunID:    runID,
			Detail:   DetailError,
			Failure:  err.Error(),
		})
		return "", fmt.Errorf("subagent %s: %w", preset.Name, err)
	}

	r.emit(sessions.Event{
		Kind:     sessions.KindSubagent,
		Subagent: preset.Name,
		RunID:    runID,
		Detail:   DetailReport,
		Text:     result.Answer,
	})
	return result.Answer, nil
}

// gate enforces the preset's engagement requirements (§5.4, §6.1). The gate
// follows what the role presumes: an engagement-gated preset runs only while
// an engagement is active, and a preset that presumes a foothold also needs
// the rules of engagement to permit exploitation.
func (r *Runner) gate(preset Preset) error {
	if !preset.EngagementGated {
		return nil
	}
	if r.cfg.Engine == nil || r.cfg.Engine.Mode() != policy.ModeEngagement {
		return fmt.Errorf("subagent: role %q is engagement-gated; activate an engagement before dispatching it", preset.Name)
	}
	if preset.RequiresExploit && (r.cfg.ExploitAllowed == nil || !r.cfg.ExploitAllowed()) {
		return fmt.Errorf("subagent: role %q is refused: the rules of engagement do not permit exploitation (exploit_allowed)", preset.Name)
	}
	return nil
}

// engagementMode is the mode name the frame renders. The frame is stamped only
// for a run dispatched inside an engagement: a safe-mode run has no
// authorization to describe.
const engagementMode = string(policy.ModeEngagement)

// systemPrompt is the preset's prompt, with the frozen engagement frame
// appended when an engagement is active (docs/specialist-subagents.md §4). The
// prompt is built once, for this run, so the frame is fixed for the run's life.
func (r *Runner) systemPrompt(preset Preset) (string, error) {
	prompt := preset.SystemPrompt()
	if r.cfg.Engagement == nil || r.cfg.Engine == nil || r.cfg.Engine.Mode() != policy.ModeEngagement {
		return prompt, nil
	}
	ctx := r.cfg.Engagement()
	if ctx == nil {
		return prompt, nil
	}
	frame, err := renderFrame(engagementMode, ctx)
	if err != nil {
		return "", fmt.Errorf("subagent %s: %w", preset.Name, err)
	}
	return prompt + "\n" + frame, nil
}

// emit publishes one lifecycle event, tolerating a nil bus.
func (r *Runner) emit(ev sessions.Event) {
	if r.cfg.Emit != nil {
		r.cfg.Emit(ev)
	}
}
