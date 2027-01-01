package agent

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/diff"
	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/model/repair"
	"github.com/mobley-trent/styx-agent/internal/policy"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

// Bounds (§4.1, §3.3). Every one is config-overridable through the loop's
// options; these are the spec defaults.
const (
	// DefaultMaxTurns is the main loop's turn cap.
	DefaultMaxTurns = 200
	// DefaultMaxParallel is the parallel tool-dispatch cap.
	DefaultMaxParallel = 8
	// DefaultMaxRepairs is the repair budget per turn before the turn aborts.
	DefaultMaxRepairs = 2
	// DefaultMaxToolOutput is the per-result capture truncation cap.
	DefaultMaxToolOutput = 64 * 1024
)

// Errors the loop reports. Callers branch on these with errors.Is.
var (
	// ErrTurnCap is a loop that hit its turn bound without a final answer.
	ErrTurnCap = errors.New("agent: turn cap reached")
	// ErrStreamIncomplete is a model stream that ended without either a
	// completion event or an error — the turn's outcome is unknown.
	ErrStreamIncomplete = errors.New("agent: model stream ended without a completion event")
)

// AuditWriter is the loop's audit sink: one record per tool call, written
// before execution. It is fail-closed — a write error denies the call (§6.5).
type AuditWriter interface {
	Append(rec audit.Record) error
}

// Decision is an operator's resolution of a permission prompt (§6.4).
type Decision string

const (
	// DecisionAllowOnce runs this call only.
	DecisionAllowOnce Decision = "allow-once"
	// DecisionAllowSession runs this call and, for the rest of the session,
	// every call of the same tool that would otherwise prompt.
	DecisionAllowSession Decision = "allow-session"
	// DecisionDeny refuses the call.
	DecisionDeny Decision = "deny"
)

// PromptRequest is one live permission ask (§9.3): enough for the TUI to
// render tool, parameters, and why the engine prompted.
type PromptRequest struct {
	// Tool is the invoked tool's name.
	Tool string
	// Params is the call's verbatim parameter object.
	Params map[string]any
	// Reason is the engine's audit-facing reason (out-of-scope, rule-match,
	// default-table).
	Reason policy.Reason
	// Subagent is the role of the subagent run that made the call, empty for
	// the main loop (§4.2, §9.3). The TUI renders it as attribution so a
	// nested run's prompt is never mistaken for the main stream's.
	Subagent string
}

// Prompter resolves a *prompt* verdict. It is the harness's live ask; the
// session-scoped allow decisions it returns are remembered by the loop.
type Prompter interface {
	Prompt(ctx context.Context, req PromptRequest) (Decision, error)
}

// DenyPrompter refuses every prompt. It is the default, and the safe one: a
// loop with no interactive prompter never widens a guarded action on its own.
type DenyPrompter struct{}

// Prompt implements Prompter.
func (DenyPrompter) Prompt(context.Context, PromptRequest) (Decision, error) {
	return DecisionDeny, nil
}

// DiffDecision is an operator's resolution of a rendered diff (§9.2).
type DiffDecision string

const (
	// DiffAccept applies this change.
	DiffAccept DiffDecision = "accept"
	// DiffReject leaves the file untouched.
	DiffReject DiffDecision = "reject"
	// DiffAcceptRest applies this change and every later diff this turn
	// without asking again.
	DiffAcceptRest DiffDecision = "accept-rest-of-turn"
)

// DiffRequest is one staged write's diff, as the operator sees it (§9.2).
type DiffRequest struct {
	// Tool is the invoked tool's name.
	Tool string
	// Params is the call's verbatim parameter object.
	Params map[string]any
	// Diff is the proposed change.
	Diff *diff.FileDiff
	// Subagent is the role of the subagent run that staged the change, empty
	// for the main loop (§4.2).
	Subagent string
}

// DiffReviewer resolves a diff-class tool's staged change (§9.2). It runs only
// after the policy verdict already admitted the call.
type DiffReviewer interface {
	Review(ctx context.Context, req DiffRequest) (DiffDecision, error)
}

// AutoReviewer accepts every diff. It is the default: the permission prompt
// has already gated the call, so with no interactive reviewer the write
// proceeds rather than stalling.
type AutoReviewer struct{}

// Review implements DiffReviewer.
func (AutoReviewer) Review(context.Context, DiffRequest) (DiffDecision, error) {
	return DiffAccept, nil
}

// PlanAction is one action a plan pre-authorizes for a turn (§9.2). A call
// matches when the tool names match exactly and every entry in Params equals
// the call's corresponding parameter; an empty Params matches any call to the
// tool.
type PlanAction struct {
	// Tool is the tool the action authorizes.
	Tool string
	// Params are the parameter values the action authorizes; empty means any.
	Params map[string]any
}

// Plan is a proposed multi-step plan (§9.2).
type Plan struct {
	// Actions are the pre-authorizations the plan asks for.
	Actions []PlanAction
}

// PlanApprover resolves a proposed plan. Approving pre-authorizes exactly the
// listed actions for the rest of the turn; it never overrides hard denies,
// ROE limits, or scope checks.
type PlanApprover interface {
	Approve(ctx context.Context, plan Plan) (bool, error)
}

// DenyPlanApprover rejects every plan. It is the default, and the safe one: a
// loop with no interactive approver never pre-authorizes anything.
type DenyPlanApprover struct{}

// Approve implements PlanApprover.
func (DenyPlanApprover) Approve(context.Context, Plan) (bool, error) {
	return false, nil
}

// Result is one completed loop run.
type Result struct {
	// Answer is the model's final answer text.
	Answer string
	// Messages is the full conversation after the run, excluding the system
	// prompt: the history the run was given, the input, and every assistant
	// turn and tool result appended, in order. It is post-compaction, so a
	// caller that stores conversations must replace rather than append (§4.5).
	Messages []model.Message
	// Turns is how many model turns the run consumed.
	Turns int
}

// Loop is the single hand-rolled agent cycle (§4.1): system-prompt assembly →
// model call → repair/validation → policy verdicts → audit → dispatch →
// results → repeat, bounded by the turn cap. It is safe for one Run at a time;
// the app owns a session's loop.
type Loop struct {
	client model.ModelClient
	// toolsMu guards tools so a mid-session authorization can swap the
	// registry while a turn is reading it.
	toolsMu sync.RWMutex
	tools   *Registry
	engine  *policy.Engine
	audit   AuditWriter
	prompt  string
	model   string
	// modelResolver, when set, overrides model at each request: it lets an
	// operator swap models mid-session without rebuilding the loop (§3.1). Nil
	// keeps the fixed model.
	modelResolver func() string
	// turnModel is the model ID resolved for the current turn, stamped into
	// audit rows.
	turnModel   string
	maxTurns    int
	maxParallel int
	maxRepairs  int
	maxOutput   int
	prompter    Prompter
	reviewer    DiffReviewer
	planner     PlanApprover
	// operatorless marks a loop whose prompts have nobody to answer them
	// (docs/headless-ci.md §3): a prompt resolves to a deny carrying
	// no-operator, and a diff is applied only when the call was already
	// allowed (§4.1).
	operatorless bool
	emit         func(sessions.Event)
	isolation    func() audit.Isolation
	now          func() time.Time
	subagent     string
	subagentRun  string
	compactor    *Compactor
	// digest supplies the engagement-state digest the loop tail-appends when
	// state changes (docs/engagement-state.md §8). Nil appends none, which is
	// what a subagent run gets: a subagent consumes state through state_query
	// and reports to the parent, which carries the view.
	digest StateDigest
	// budget, when set, is the run's spend reader: the between-turns seam
	// refuses the next model call once the ceiling is spent, and announces
	// the graduated warnings below it (docs/budget-cap.md §4, §5). Nil is an
	// unbudgeted run, which the seam leaves untouched.
	budget BudgetReader
	// budgetNote is the note text last appended, so a level is announced once
	// per run and re-appended only when compaction evicted the note.
	budgetNote string

	// compactArmed is the hysteresis flag for auto-compaction (§4.5). It is
	// per-loop, so a shared Compactor carries no per-conversation state.
	compactArmed bool

	// reviewMu serializes operator interactions that happen during parallel
	// tool execution (diff reviews and plan approvals), so at most one card
	// is live at a time.
	reviewMu sync.Mutex

	mu         sync.Mutex
	session    map[string]bool // tool names allowed for the rest of the session
	plan       []PlanAction
	acceptRest bool
}

// LoopOption configures a Loop at construction.
type LoopOption func(*Loop)

// WithMaxTurns overrides the turn cap.
func WithMaxTurns(n int) LoopOption {
	return func(l *Loop) {
		if n > 0 {
			l.maxTurns = n
		}
	}
}

// WithMaxParallel overrides the parallel-dispatch cap.
func WithMaxParallel(n int) LoopOption {
	return func(l *Loop) {
		if n > 0 {
			l.maxParallel = n
		}
	}
}

// WithMaxRepairs overrides the per-turn repair budget.
func WithMaxRepairs(n int) LoopOption {
	return func(l *Loop) {
		if n >= 0 {
			l.maxRepairs = n
		}
	}
}

// WithMaxToolOutput overrides the per-result truncation cap, in bytes.
func WithMaxToolOutput(n int) LoopOption {
	return func(l *Loop) {
		if n > 0 {
			l.maxOutput = n
		}
	}
}

// WithPrompter sets the permission prompter. Nil keeps the deny-by-default
// prompter.
func WithPrompter(p Prompter) LoopOption {
	return func(l *Loop) {
		if p != nil {
			l.prompter = p
		}
	}
}

// WithDiffReviewer sets the reviewer for diff-class writes (§9.2). Nil keeps
// the accept-by-default reviewer.
func WithDiffReviewer(r DiffReviewer) LoopOption {
	return func(l *Loop) {
		if r != nil {
			l.reviewer = r
		}
	}
}

// WithPlanApprover sets the approver for proposed plans (§9.2). Nil keeps the
// deny-by-default approver.
func WithPlanApprover(p PlanApprover) LoopOption {
	return func(l *Loop) {
		if p != nil {
			l.planner = p
		}
	}
}

// WithNoOperator marks a loop with no interactive operator attached
// (docs/headless-ci.md §3). A prompt verdict then resolves to a deny carrying
// ReasonNoOperator instead of reaching a prompter, and a diff-class call is
// applied only when its resolved verdict was allow (§4.1). Subagent loops are
// built from the same options, so a nested run inherits it.
func WithNoOperator() LoopOption {
	return func(l *Loop) { l.operatorless = true }
}

// WithEmitter sets the session event bus (§4.3). Every event the loop
// produces — deltas, messages, calls, verdicts, results, errors — is
// published here; the TUI and the session JSONL are both consumers.
func WithEmitter(emit func(sessions.Event)) LoopOption {
	return func(l *Loop) {
		if emit != nil {
			l.emit = emit
		}
	}
}

// WithClock overrides the clock the loop stamps emitted events with.
func WithClock(now func() time.Time) LoopOption {
	return func(l *Loop) {
		if now != nil {
			l.now = now
		}
	}
}

// WithIsolationProvider sets the container enforcement level the loop stamps
// into every audit record (§7.5). It is read at audit-write time, so a session
// container that starts mid-run is reflected as soon as it is real. Nil keeps
// an empty isolation (tests and non-container runs).
func WithIsolationProvider(f func() audit.Isolation) LoopOption {
	return func(l *Loop) {
		if f != nil {
			l.isolation = f
		}
	}
}

// WithModel overrides the model ID requests name. Empty keeps the client's
// configured default.
func WithModel(id string) LoopOption {
	return func(l *Loop) {
		l.model = id
	}
}

// WithModelResolver supplies the model ID at request time instead of
// construction time, so an operator's /model swap applies to this loop and to
// every subagent loop built from the same options without a rebuild (§3.1).
// Nil keeps the fixed model.
func WithModelResolver(resolve func() string) LoopOption {
	return func(l *Loop) {
		if resolve != nil {
			l.modelResolver = resolve
		}
	}
}

// WithSubagent marks this as a subagent loop for the named role (§4.2). Every
// audit record, prompt, and emitted event the loop produces is attributed to
// that role, so a nested run's activity is never mistaken for the main
// stream's. Empty means the main loop.
func WithSubagent(role string) LoopOption {
	return func(l *Loop) {
		l.subagent = role
	}
}

// WithSubagentRun identifies this subagent run within its role, so two
// concurrent runs of the same preset stay distinct. Empty means the role name
// is the only attribution.
func WithSubagentRun(runID string) LoopOption {
	return func(l *Loop) {
		l.subagentRun = runID
	}
}

// WithStateDigest sets the engagement-state digest source the loop appends
// from (docs/engagement-state.md §8). The store owns when a digest is due; the
// loop owns where it goes. Leave it unset — the subagent case — and no digest
// is appended.
func WithStateDigest(d StateDigest) LoopOption {
	return func(l *Loop) { l.digest = d }
}

// StateDigest supplies the engagement-state digest the loop appends to the
// conversation when state changes (docs/engagement-state.md §8).
type StateDigest interface {
	// Digest returns the digest body to append and whether one is due. force
	// re-appends one even when state has not changed, which is how a digest
	// returns after compaction evicted the one a conversation carried.
	Digest(force bool) (string, bool)
}

// StateDigestFunc adapts a function to StateDigest.
func StateDigestFunc(f func(force bool) (string, bool)) StateDigest { return digestFunc(f) }

// digestFunc implements StateDigest over a plain function.
type digestFunc func(force bool) (string, bool)

// Digest implements StateDigest.
func (f digestFunc) Digest(force bool) (string, bool) { return f(force) }

// WithCompactor installs context compaction (§4.5). Nil (the default) leaves
// the loop uncompacted. The compactor is stateless, so one instance may be
// shared across loops; the hysteresis flag lives on each loop.
func WithCompactor(c *Compactor) LoopOption {
	return func(l *Loop) {
		if c != nil {
			l.compactor = c
		}
	}
}

// NewLoop builds a loop. Then systemPrompt is the byte-stable prefix (§3.3);
// the audit writer may be nil, in which case every call is denied — the
// fail-closed reading of "the audit trail could not be written".
func NewLoop(client model.ModelClient, tools *Registry, engine *policy.Engine, aud AuditWriter, systemPrompt string, opts ...LoopOption) *Loop {
	l := &Loop{
		client:       client,
		tools:        tools,
		engine:       engine,
		audit:        aud,
		prompt:       systemPrompt,
		maxTurns:     DefaultMaxTurns,
		maxParallel:  DefaultMaxParallel,
		maxRepairs:   DefaultMaxRepairs,
		maxOutput:    DefaultMaxToolOutput,
		prompter:     DenyPrompter{},
		reviewer:     AutoReviewer{},
		planner:      DenyPlanApprover{},
		isolation:    func() audit.Isolation { return "" },
		session:      make(map[string]bool),
		now:          time.Now,
		compactArmed: true,
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// SetTools replaces the loop's tool set, so a tool registered mid-session (a
// remote MCP server's tools after the operator authorized it) is visible on
// the next call. Nothing is admitted un-gated: every call still passes the
// policy engine and the audit trail (§5.5).
func (l *Loop) SetTools(tools *Registry) {
	if tools != nil {
		l.toolsMu.Lock()
		l.tools = tools
		l.toolsMu.Unlock()
	}
}

// toolRegistry returns the tool registry in force for one lookup.
func (l *Loop) toolRegistry() *Registry {
	l.toolsMu.RLock()
	defer l.toolsMu.RUnlock()
	return l.tools
}

// Run executes the loop for one user input against a prior conversation. The
// history is what a resumed session replays (§10.1); the loop prepends the
// system prompt itself and never persists it.
func (l *Loop) Run(ctx context.Context, history []model.Message, input string) (Result, error) {
	// Turn-scoped pre-authorization (§9.2) never leaks between turns: a plan
	// approved last turn, or an accept-rest-of-turn, starts fresh.
	l.resetTurnAuthorization()

	messages := make([]model.Message, 0, len(history)+4)
	messages = append(messages, model.Message{Role: model.RoleSystem, Content: l.prompt})
	messages = append(messages, history...)
	messages = append(messages, model.Message{Role: model.RoleUser, Content: input})
	l.emitEvent(sessions.Event{Kind: sessions.KindUser, Text: input})

	// One repair budget per run, not per model turn: a repair spans model
	// turns — the model is told what was wrong and calls again (§4.1).
	repairer := repair.NewRepairer(repair.NewValidator(l.toolRegistry().Descriptors()), l.maxRepairs)

	for turn := 1; ; turn++ {
		if turn > l.maxTurns {
			err := fmt.Errorf("%w: %d turns without a final answer", ErrTurnCap, l.maxTurns)
			l.emitEvent(sessions.Event{Kind: sessions.KindError, Turn: turn, Failure: err.Error()})
			return Result{Turns: turn - 1, Messages: conversation(messages)}, err
		}

		// The budget is a between-turns concern (docs/budget-cap.md §4): the
		// turn that crossed the ceiling has completed and its tool calls have
		// run, so what this seam refuses is the next model call — post-hoc
		// accounting, so the overshoot is real rather than estimated.
		var budgetErr error
		messages, budgetErr = l.checkBudget(messages, turn)
		if budgetErr != nil {
			return Result{Turns: turn - 1, Messages: conversation(messages)}, budgetErr
		}

		// Compaction is a between-turns concern (§4.5): it runs at the
		// boundary before each model call — including the first, so an
		// over-threshold history (a long resumed session) is compacted before
		// it is sent — and never while a turn's tool calls are in flight.
		messages = l.maybeCompact(ctx, messages, turn)

		// The state digest is tail-appended just before the model call, so the
		// byte-stable prefix keeps warming the cache and a digest the
		// conversation no longer carries returns (docs/engagement-state.md §8).
		messages = l.appendDigest(messages, turn)

		out, err := l.streamTurn(ctx, messages, turn)
		if err != nil {
			l.emitEvent(sessions.Event{Kind: sessions.KindError, Turn: turn, Failure: failureText(err)})
			return Result{Turns: turn, Messages: conversation(messages)}, err
		}

		messages = append(messages, model.Message{
			Role:      model.RoleAssistant,
			Content:   out.text,
			Reasoning: out.reasoning,
			ToolCalls: out.calls,
		})
		l.emitEvent(sessions.Event{
			Kind:      sessions.KindAssistant,
			Turn:      turn,
			Text:      out.text,
			Reasoning: out.reasoning,
			Calls:     callRefs(out.calls),
		})

		// A completed turn the provider reported no usage for is a turn the
		// cap cannot price, so a budgeted run ends here rather than continue
		// with a ceiling it is not enforcing (docs/budget-cap.md §6). The
		// turn's own tool calls still run first: every call the model made
		// gets a result, and a tool costs no model money either way.
		unpriced := l.budget != nil && out.usage == nil

		if len(out.calls) == 0 {
			if unpriced {
				return l.stopUnmeasured(turn, messages)
			}
			return Result{Answer: out.text, Turns: turn, Messages: conversation(messages)}, nil
		}

		results, err := l.dispatch(ctx, repairer, out.calls, turn)
		messages = append(messages, results...)
		if err != nil {
			l.emitEvent(sessions.Event{Kind: sessions.KindError, Turn: turn, Failure: failureText(err)})
			return Result{Turns: turn, Messages: conversation(messages)}, err
		}
		if unpriced {
			return l.stopUnmeasured(turn, messages)
		}
	}
}

// failureText names a run-ending failure for the session's error event. A
// canceled context is a turn the operator interrupted, not a fault to
// diagnose, so it reads as one (§9.2, docs/tui-parity.md §5); the turn's
// partial conversation is already in the result, so the abort stays
// resumable.
func failureText(err error) string {
	if errors.Is(err, context.Canceled) {
		return "turn interrupted"
	}
	return err.Error()
}

// conversation returns the model conversation without its system prompt. The
// system prompt is the byte-stable prefix and is never part of the transcript
// (§3.3); compaction must never see it.
func conversation(messages []model.Message) []model.Message {
	if len(messages) == 0 {
		return nil
	}
	return messages[1:]
}

// maybeCompact runs the automatic compaction path between turns (§4.5),
// preserving the system prompt byte-for-byte and emitting the session event.
func (l *Loop) maybeCompact(ctx context.Context, messages []model.Message, turn int) []model.Message {
	if l.compactor == nil || len(messages) == 0 {
		return messages
	}
	out, result, armed, err := l.compactor.MaybeCompact(ctx, messages[1:], l.compactArmed)
	l.compactArmed = armed
	if err != nil {
		// Compaction is best-effort: a failed summarization leaves the
		// conversation intact and surfaces the failure rather than aborting
		// the run.
		l.emitEvent(sessions.Event{Kind: sessions.KindError, Turn: turn, Failure: "compaction failed: " + err.Error()})
		return messages
	}
	if result == nil {
		return messages
	}
	compacted := make([]model.Message, 0, len(out)+1)
	compacted = append(compacted, messages[0])
	compacted = append(compacted, out...)
	l.emitEvent(sessions.Event{Kind: sessions.KindCompaction, Turn: turn, Detail: result.Detail})
	return compacted
}

// digestPrefix marks the harness-appended engagement-state digest message
// (docs/engagement-state.md §8). It is what identifies a digest inside a
// conversation, so the loop can tell whether the one it carries is still there.
const digestPrefix = "[engagement state]"

// digestMessage renders one digest as the system message the model sees.
func digestMessage(body string) string {
	return digestPrefix + "\n" + strings.TrimSpace(body)
}

// appendDigest tail-appends the engagement-state digest when one is due (§8):
// state changed since the last digest, or the conversation no longer carries
// one because compaction evicted it (or /clear dropped it).
func (l *Loop) appendDigest(messages []model.Message, turn int) []model.Message {
	if l.digest == nil {
		return messages
	}
	body, due := l.digest.Digest(!hasDigest(messages))
	if !due || strings.TrimSpace(body) == "" {
		return messages
	}
	l.emitEvent(sessions.Event{Kind: sessions.KindStateDigest, Turn: turn, Text: body})
	return append(messages, model.Message{Role: model.RoleSystem, Content: digestMessage(body)})
}

// hasDigest reports whether the conversation still carries a state digest.
func hasDigest(messages []model.Message) bool {
	for _, m := range messages {
		if m.Role == model.RoleSystem && strings.HasPrefix(m.Content, digestPrefix) {
			return true
		}
	}
	return false
}

// turnOutput is one streamed model turn, assembled.
type turnOutput struct {
	text      string
	reasoning string
	calls     []model.ToolCall
	usage     *model.Usage
}

// currentModel is the model ID this loop's requests name: the dynamic
// resolver when one is configured, else the fixed model.
func (l *Loop) currentModel() string {
	if l.modelResolver != nil {
		return l.modelResolver()
	}
	return l.model
}

// streamTurn consumes one model stream, emitting deltas live and returning the
// assembled turn.
func (l *Loop) streamTurn(ctx context.Context, messages []model.Message, turn int) (turnOutput, error) {
	// Resolve the model once per turn and reuse it for the request and the
	// usage event, so a mid-turn /model swap cannot misprice the turn.
	modelID := l.currentModel()
	l.turnModel = modelID
	ch, err := l.client.StreamTurn(ctx, model.ModelRequest{
		Model:    modelID,
		Messages: messages,
		Tools:    l.toolRegistry().Descriptors(),
	})
	if err != nil {
		return turnOutput{}, err
	}

	var out turnOutput
	done := false
	for ev := range ch {
		switch ev.Kind {
		case model.EventTextDelta:
			out.text += ev.Text
			l.emitEvent(sessions.Event{Kind: sessions.KindTextDelta, Turn: turn, Text: ev.Text})
		case model.EventReasoningDelta:
			out.reasoning += ev.Reasoning
			l.emitEvent(sessions.Event{Kind: sessions.KindReasoningDelta, Turn: turn, Text: ev.Reasoning})
		case model.EventToolCall:
			if ev.ToolCall != nil {
				out.calls = append(out.calls, *ev.ToolCall)
			}
		case model.EventDone:
			out.usage = ev.Usage
			done = true
			if ev.Usage != nil {
				// One usage event per completed turn: the status bar folds it
				// into the session's cost and the JSONL can reconstruct it
				// (§3.1, §9.1).
				l.emitEvent(sessions.Event{
					Kind:             sessions.KindUsage,
					Turn:             turn,
					Model:            modelID,
					PromptTokens:     ev.Usage.PromptTokens,
					CompletionTokens: ev.Usage.CompletionTokens,
					CacheHitTokens:   ev.Usage.CacheHitTokens,
					CacheMissTokens:  ev.Usage.CacheMissTokens,
				})
			}
		case model.EventError:
			if ev.Err != nil {
				return out, ev.Err
			}
			return out, ErrStreamIncomplete
		}
	}
	if !done {
		// A canceled context is the operator interrupting the turn
		// (docs/tui-parity.md §5), not a malformed stream. The client may
		// have raced the cancellation and closed its channel without an
		// error event, so report the cancellation itself: the abort then
		// surfaces as an interrupt rather than an unknown outcome.
		if err := ctx.Err(); err != nil {
			return out, err
		}
		return out, ErrStreamIncomplete
	}
	return out, nil
}

// admission is one tool call after validation and the policy gate: either it
// is cleared to execute, or it already has the result text the model will see
// (a validation failure, a denial, or a fail-closed audit error).
type admission struct {
	call   model.ToolCall
	tool   Tool
	params map[string]any
	// verdict is the resolved audit verdict the call ran under. Headless diff
	// review reads it: a change is applied only when the call was already
	// allowed (docs/headless-ci.md §4.1).
	verdict  audit.Verdict
	exec     bool
	content  string
	resolved bool
}

// message is the tool message this admission contributes to the conversation.
func (a admission) message() model.Message {
	return model.Message{Role: model.RoleTool, ToolCallID: a.call.ID, Content: a.content}
}

// dispatch runs the normative order (§5.3) over one turn's tool calls: schema
// validation → policy verdict → audit write → dispatch, then returns the tool
// messages in call order. Execution is parallel, bounded by the parallel cap.
func (l *Loop) dispatch(ctx context.Context, repairer *repair.Repairer, calls []model.ToolCall, turn int) ([]model.Message, error) {
	admissions := make([]admission, len(calls))
	var toRun []int
	for i, call := range calls {
		adm, err := l.admit(ctx, repairer, call, turn)
		admissions[i] = adm
		if err != nil {
			// The repair budget is spent: the turn aborts, but the calls
			// already resolved still belong to the conversation. Calls
			// admitted but not yet dispatched get an abort result rather
			// than an empty one.
			l.abandon(ctx, admissions, turn)
			return messagesFor(admissions), fmt.Errorf("%w: %w", repair.ErrTurnAborted, err)
		}
		if adm.exec {
			toRun = append(toRun, i)
		}
	}

	l.runAll(ctx, admissions, toRun, turn)

	return messagesFor(admissions), nil
}

// abandon resolves every admitted-but-undispatched call with an abort result,
// so the model always sees an answer for each call it made.
func (l *Loop) abandon(_ context.Context, admissions []admission, turn int) {
	for i := range admissions {
		adm := &admissions[i]
		if !adm.resolved || !adm.exec || adm.content != "" {
			continue
		}
		adm.exec = false
		adm.content = "call not executed: the turn aborted before dispatch"
		l.emitEvent(sessions.Event{Kind: sessions.KindToolResult, Turn: turn, Tool: adm.call.Name, CallID: adm.call.ID, Failure: adm.content})
	}
}

// messagesFor collects the admissions' tool messages in call order. Only
// resolved admissions contribute: a call the dispatch never reached (the turn
// aborted before it) has no result to report, and inventing one would leave
// the model an empty answer to a call it made.
func messagesFor(admissions []admission) []model.Message {
	out := make([]model.Message, 0, len(admissions))
	for _, adm := range admissions {
		if !adm.resolved {
			continue
		}
		out = append(out, adm.message())
	}
	return out
}

// admit validates one call, resolves its verdict, and writes its audit record
// before it may execute. A nil error means "the turn may continue"; a non-nil
// error is fatal to the turn (the repair budget is spent).
func (l *Loop) admit(ctx context.Context, repairer *repair.Repairer, call model.ToolCall, turn int) (admission, error) {
	adm := admission{call: call}

	// 1. Schema validation (repair layer, §4.1). The abort check comes first:
	// the exhausted-budget error wraps the feedback, so a bare errors.As would
	// mistake it for one more repair to feed back.
	if err := repairer.Check(call); err != nil {
		adm.resolved = true
		if errors.Is(err, repair.ErrTurnAborted) {
			// The turn aborts, but the call still gets a result: the
			// conversation must not keep an assistant turn whose tool calls
			// went unanswered, or a resumed session would replay an invalid
			// exchange.
			adm.content = fmt.Sprintf("call not executed: %v", err)
			l.emitEvent(sessions.Event{Kind: sessions.KindToolResult, Turn: turn, Tool: call.Name, CallID: call.ID, Failure: adm.content})
			return adm, err
		}
		var feedback *repair.Feedback
		if errors.As(err, &feedback) {
			adm.content = feedback.Error()
			l.emitEvent(sessions.Event{
				Kind:    sessions.KindToolResult,
				Turn:    turn,
				Tool:    call.Name,
				CallID:  call.ID,
				Failure: adm.content,
			})
			return adm, nil
		}
		return adm, err
	}

	adm.resolved = true
	params, err := call.Params()
	if err != nil {
		// Defense in depth: validation passed, so decoding should not fail.
		adm.content = fmt.Sprintf("invalid arguments for tool %q: %v", call.Name, err)
		l.emitEvent(sessions.Event{Kind: sessions.KindToolResult, Turn: turn, Tool: call.Name, CallID: call.ID, Failure: adm.content})
		return adm, nil
	}
	tool, ok := l.toolRegistry().Lookup(call.Name)
	if !ok {
		adm.content = fmt.Sprintf("unknown tool %q: it is not in this session's tool set", call.Name)
		l.emitEvent(sessions.Event{Kind: sessions.KindToolResult, Turn: turn, Tool: call.Name, CallID: call.ID, Failure: adm.content})
		return adm, nil
	}

	// 2. Policy verdict (§6.1).
	verdict := l.engine.Decide(policy.Call{
		Tool:         call.Name,
		Params:       params,
		ScopeTargets: toolTargets(tool, params),
		Destructive:  tool.Destructive,
		ExploitClass: tool.ExploitClass,
		PublicReach:  tool.PublicReach,
	})

	// 3. Resolve a prompt live (§6.4).
	auditVerdict, reason, err := l.resolve(ctx, verdict, call, params)
	if err != nil {
		adm.content = fmt.Sprintf("tool call not executed: %v", err)
		l.emitEvent(sessions.Event{Kind: sessions.KindToolResult, Turn: turn, Tool: call.Name, CallID: call.ID, Failure: adm.content})
		return adm, nil
	}

	// 4. Audit write, before execution. Fail closed (§6.5). A call the
	// session cache will answer is noted as one: the decision is unchanged and
	// nothing leaves the machine, and the record on its own shows both
	// (docs/web-search-and-osint.md §9). A denied call is never probed: it will
	// not run, so it answers nothing. Two identical calls admitted before
	// either runs both miss here, and the doc states that limit (§9).
	var cacheHit bool
	if auditVerdict != audit.VerdictDeny && auditVerdict != audit.VerdictHardDeny {
		cacheHit = tool.CacheHit != nil && tool.CacheHit(params)
	}
	if err := l.writeAudit(call, params, auditVerdict, reason, tool.ExploitClass, cacheHit); err != nil {
		adm.content = fmt.Sprintf("tool call denied: the audit trail could not be written (%v)", err)
		l.emitEvent(sessions.Event{Kind: sessions.KindError, Turn: turn, Tool: call.Name, Failure: adm.content})
		l.emitEvent(sessions.Event{Kind: sessions.KindToolResult, Turn: turn, Tool: call.Name, CallID: call.ID, Failure: adm.content})
		return adm, nil
	}

	l.emitEvent(sessions.Event{
		Kind:      sessions.KindToolCall,
		Turn:      turn,
		Tool:      call.Name,
		CallID:    call.ID,
		Params:    params,
		Arguments: call.Arguments,
		Verdict:   string(auditVerdict),
		Reason:    string(reason),
	})

	if auditVerdict == audit.VerdictDeny || auditVerdict == audit.VerdictHardDeny {
		adm.content = denialText(call.Name, reason)
		l.emitEvent(sessions.Event{Kind: sessions.KindToolResult, Turn: turn, Tool: call.Name, CallID: call.ID, Failure: adm.content})
		return adm, nil
	}

	adm.tool = tool
	adm.params = params
	adm.verdict = auditVerdict
	adm.exec = true
	return adm, nil
}

// resolve turns a policy verdict into the audit verdict, asking the prompter
// when the engine returned a prompt. The returned reason is the audit-facing
// justification: it is the engine's reason except when no operator is attached,
// where it becomes no-operator so the record says which silence refused the
// call (docs/headless-ci.md §3).
func (l *Loop) resolve(ctx context.Context, verdict policy.VerdictResult, call model.ToolCall, params map[string]any) (audit.Verdict, policy.Reason, error) {
	switch verdict.Verdict {
	case policy.VerdictDeny:
		return audit.VerdictHardDeny, verdict.Reason, nil
	case policy.VerdictAllow:
		return audit.VerdictAllow, verdict.Reason, nil
	}

	// Plan pre-authorization (§9.2) skips the per-step prompt for exactly the
	// listed actions. It never overrides a hard deny (the deny case above),
	// an ROE violation (also a deny), or a scope check: an out-of-scope
	// target still prompts even when a plan lists it.
	if verdict.Reason != policy.ReasonOutOfScope && l.planAllows(call.Name, params) {
		return audit.VerdictAllowPlan, verdict.Reason, nil
	}

	// A session allow covers the tool for the rest of the session, but it is
	// never a scope grant or a detonation approval: an out-of-scope target and
	// a destructive call still prompt on every attempt (§6.2, §8.3).
	if verdict.Reason != policy.ReasonOutOfScope && verdict.Reason != policy.ReasonDestructive && l.sessionAllowed(call.Name) {
		return audit.VerdictAllowSession, verdict.Reason, nil
	}

	// No operator is attached (docs/headless-ci.md §3). A prompt never becomes
	// an allow: nothing was asked, so nothing was granted. The row stays a
	// deny, the reason names the silence, and the turn continues as it would
	// after a human's deny.
	if l.operatorless {
		return audit.VerdictDeny, policy.ReasonNoOperator, nil
	}

	decision, err := l.prompter.Prompt(ctx, PromptRequest{
		Tool:     call.Name,
		Params:   params,
		Reason:   verdict.Reason,
		Subagent: l.subagent,
	})
	if err != nil {
		return audit.VerdictDeny, verdict.Reason, fmt.Errorf("permission prompt for %q: %w", call.Name, err)
	}
	switch decision {
	case DecisionAllowOnce:
		return audit.VerdictAllowOnce, verdict.Reason, nil
	case DecisionAllowSession:
		l.rememberSession(call.Name)
		return audit.VerdictAllowSession, verdict.Reason, nil
	default:
		return audit.VerdictDeny, verdict.Reason, nil
	}
}

// writeAudit appends one decision to the audit trail, noting whether a cache
// will answer the call instead of the outside world. A nil writer is a
// fail-closed writer: nothing is recorded, so nothing runs.
func (l *Loop) writeAudit(call model.ToolCall, params map[string]any, verdict audit.Verdict, reason policy.Reason, exploitClass, cacheHit bool) error {
	if l.audit == nil {
		return errors.New("no audit writer configured")
	}
	modelID := l.turnModel
	if modelID == "" {
		modelID = l.currentModel()
	}
	record := audit.Record{
		Mode:      audit.Mode(l.engine.Mode()),
		Tool:      call.Name,
		Params:    params,
		Verdict:   verdict,
		Reason:    string(reason),
		Subagent:  l.subagent,
		Isolation: l.isolation(),
		Model:     modelID,
		CacheHit:  cacheHit,
	}
	// An exploit-class decision records the level that governed it, so an
	// exploit approved without a prompt is visible as one in the forensic
	// record (docs/exploitation-phase.md §6). Other calls carry no level: the
	// dial does not apply to them.
	if exploitClass {
		record.Autonomy = string(l.engine.Autonomy())
	}
	return l.audit.Append(record)
}

// runAll executes the admitted calls, at most maxParallel at a time, filling
// each admission's result content and emitting its result event.
func (l *Loop) runAll(ctx context.Context, admissions []admission, indexes []int, turn int) {
	limit := l.maxParallel
	if limit < 1 {
		limit = 1
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for _, i := range indexes {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			l.execute(ctx, &admissions[i], turn)
		}(i)
	}
	wg.Wait()
}

// execute runs one admitted call and records its result.
func (l *Loop) execute(ctx context.Context, adm *admission, turn int) {
	result, err := l.run(ctx, adm, turn)
	ev := sessions.Event{Kind: sessions.KindToolResult, Turn: turn, Tool: adm.call.Name, CallID: adm.call.ID}
	if err != nil {
		adm.content = fmt.Sprintf("error: %v", err)
		ev.Failure = adm.content
	} else {
		truncated := false
		result, truncated = truncateOutput(result, l.maxOutput)
		adm.content = result
		ev.Result = result
		ev.Truncated = truncated
	}
	l.emitEvent(ev)
}

// run routes one admitted call to its executor: the plan tool asks for
// turn-scoped pre-authorization, diff-class tools go through the per-diff
// review flow, and everything else dispatches directly (§9.2).
func (l *Loop) run(ctx context.Context, adm *admission, turn int) (string, error) {
	// Provenance for a state write is the harness's, never the model's: the
	// loop stamps which run the call came from before any handler sees it
	// (docs/engagement-state.md §6).
	ctx = withOrigin(ctx, l.subagent)
	if adm.call.Name == PlanToolName {
		return l.approvePlanStep(ctx, adm, turn)
	}
	if adm.tool.Preview != nil {
		return l.reviewDiff(ctx, adm, turn)
	}
	return adm.tool.Handler(ctx, adm.params)
}

// reviewDiff stages a diff-class call, renders it, and applies it only on
// acceptance (§9.2).
func (l *Loop) reviewDiff(ctx context.Context, adm *admission, turn int) (string, error) {
	fd, err := adm.tool.Preview(adm.params)
	if err != nil {
		return "", err
	}
	if fd.Empty() {
		return fmt.Sprintf("%s: no change to %s", adm.call.Name, fd.Path), nil
	}
	l.emitEvent(sessions.Event{
		Kind:   sessions.KindDiff,
		Turn:   turn,
		Tool:   adm.call.Name,
		CallID: adm.call.ID,
		Path:   fd.Path,
		Diff:   fd,
	})

	// With no operator the card's authorizer is absent, not its authorization:
	// the human already authorized this class of change in a committed rule or
	// an engagement scope, so the change applies only when the call's resolved
	// verdict was allow (docs/headless-ci.md §4.1). A prompt was denied
	// upstream, so it never stages a diff at all.
	if l.operatorless {
		if adm.verdict != audit.VerdictAllow {
			return "", fmt.Errorf("rejected %s (no operator)", fd.Path)
		}
		return adm.tool.Handler(ctx, adm.params)
	}

	decision, err := l.review(ctx, adm, fd)
	if err != nil {
		return "", err
	}
	if decision == DiffReject {
		return fmt.Sprintf("the operator rejected the change to %s; the file was not modified", fd.Path), nil
	}
	return adm.tool.Handler(ctx, adm.params)
}

// review resolves one staged diff, honoring an accept-rest-of-turn already
// granted this turn.
func (l *Loop) review(ctx context.Context, adm *admission, fd *diff.FileDiff) (DiffDecision, error) {
	if l.acceptRestEnabled() {
		return DiffAccept, nil
	}
	// Serialize with other live cards: parallel writes must not stack
	// reviews. Re-check under the lock so a batch-mate's accept-rest wins.
	l.reviewMu.Lock()
	defer l.reviewMu.Unlock()
	if l.acceptRestEnabled() {
		return DiffAccept, nil
	}
	decision, err := l.reviewer.Review(ctx, DiffRequest{Tool: adm.call.Name, Params: adm.params, Diff: fd, Subagent: l.subagent})
	if err != nil {
		return DiffReject, fmt.Errorf("diff review for %q: %w", adm.call.Name, err)
	}
	if decision == DiffAcceptRest {
		l.setAcceptRest()
		return DiffAccept, nil
	}
	return decision, nil
}

// approvePlanStep renders a proposed plan and, on approval, records its
// actions as turn-scoped pre-authorization (§9.2).
func (l *Loop) approvePlanStep(ctx context.Context, adm *admission, turn int) (string, error) {
	actions, err := parsePlan(adm.params)
	if err != nil {
		return "", err
	}
	l.emitEvent(sessions.Event{
		Kind:   sessions.KindPlan,
		Turn:   turn,
		Tool:   adm.call.Name,
		CallID: adm.call.ID,
		Steps:  toPlanSteps(actions),
	})

	l.reviewMu.Lock()
	approved, err := l.planner.Approve(ctx, Plan{Actions: actions})
	l.reviewMu.Unlock()
	if err != nil {
		return "", fmt.Errorf("plan approval: %w", err)
	}
	if !approved {
		return "the plan was not approved; proceed one step at a time and expect a prompt for each consequential action", nil
	}
	l.setPlan(actions)
	return fmt.Sprintf("the plan was approved: %d action(s) are pre-authorized for the rest of this turn; hard denies, ROE limits, and scope checks still apply", len(actions)), nil
}

// resetTurnAuthorization clears turn-scoped pre-authorization at the start of
// a run.
func (l *Loop) resetTurnAuthorization() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.plan = nil
	l.acceptRest = false
}

func (l *Loop) setPlan(actions []PlanAction) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.plan = append([]PlanAction(nil), actions...)
}

func (l *Loop) currentPlan() []PlanAction {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]PlanAction(nil), l.plan...)
}

// planAllows reports whether an approved plan pre-authorizes this call.
func (l *Loop) planAllows(tool string, params map[string]any) bool {
	for _, a := range l.currentPlan() {
		if a.Tool != tool {
			continue
		}
		if paramsSubset(a.Params, params) {
			return true
		}
	}
	return false
}

// paramsSubset reports whether every entry in want is present and equal in
// got. An empty want matches anything.
func paramsSubset(want, got map[string]any) bool {
	for k, v := range want {
		g, ok := got[k]
		if !ok || !reflect.DeepEqual(g, v) {
			return false
		}
	}
	return true
}

func (l *Loop) acceptRestEnabled() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.acceptRest
}

func (l *Loop) setAcceptRest() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.acceptRest = true
}

// toPlanSteps renders plan actions for the session bus.
func toPlanSteps(actions []PlanAction) []sessions.PlanStep {
	out := make([]sessions.PlanStep, 0, len(actions))
	for _, a := range actions {
		out = append(out, sessions.PlanStep{Tool: a.Tool, Params: a.Params})
	}
	return out
}

// toolTargets maps a call's arguments onto its scope targets, tolerating a
// tool that declares none.
func toolTargets(t Tool, params map[string]any) []policy.Target {
	if t.Targets == nil {
		return nil
	}
	return t.Targets(params)
}

// denialText is the model-facing explanation of a refusal.
func denialText(tool string, reason policy.Reason) string {
	switch reason {
	case policy.ReasonROE:
		return fmt.Sprintf("tool call %q was hard-denied by the engagement's rules of engagement; this refusal is not promptable", tool)
	case policy.ReasonOutOfScope:
		return fmt.Sprintf("tool call %q was denied: the target is outside the engagement scope", tool)
	case policy.ReasonNoOperator:
		return fmt.Sprintf("tool call %q was denied: no operator is attached, so a prompted action cannot be authorized; only a project rule or an engagement scope can allow it non-interactively", tool)
	default:
		return fmt.Sprintf("tool call %q was denied by the permission policy (%s)", tool, reason)
	}
}

func (l *Loop) sessionAllowed(tool string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.session[tool]
}

func (l *Loop) rememberSession(tool string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.session[tool] = true
}

// emitEvent publishes one event on the session bus.
func (l *Loop) emitEvent(ev sessions.Event) {
	if l.emit == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = l.now()
	}
	// Every event a subagent loop emits carries the role, so the TUI can fold
	// it into the run's block and the session JSONL records where each action
	// came from (§4.2).
	if ev.Subagent == "" {
		ev.Subagent = l.subagent
	}
	if ev.RunID == "" {
		ev.RunID = l.subagentRun
	}
	l.emit(ev)
}

// truncateOutput caps a tool result at capture (§4.5). The first line always
// survives — later eviction summaries depend on it — and the marker states
// exactly how much was cut.
func truncateOutput(s string, limit int) (string, bool) {
	if limit <= 0 || len(s) <= limit {
		return s, false
	}
	keep := limit
	if nl := strings.IndexByte(s, '\n'); nl >= 0 && nl < limit {
		keep = nl + 1
	}
	head := s[:keep]
	if !strings.HasSuffix(head, "\n") {
		head += "\n"
	}
	return fmt.Sprintf("%s[agent: output truncated at %d bytes; %d bytes cut]", head, keep, len(s)-keep), true
}
