// Package app wires styx-agent startup: config load, engagement gate
// activation, and TUI boot.
//
// Boundary rule: app is composition only. It connects config, engagement,
// policy, agent, model, and tui into a running harness; it owns no logic of
// its own and defines no shared types.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mobley-trent/styx-agent/internal/agent"
	"github.com/mobley-trent/styx-agent/internal/agent/subagent"
	"github.com/mobley-trent/styx-agent/internal/apispec"
	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/browser"
	"github.com/mobley-trent/styx-agent/internal/config"
	"github.com/mobley-trent/styx-agent/internal/containerlayer"
	"github.com/mobley-trent/styx-agent/internal/diffscope"
	"github.com/mobley-trent/styx-agent/internal/engagement"
	"github.com/mobley-trent/styx-agent/internal/engagementstate"
	"github.com/mobley-trent/styx-agent/internal/findingsexport"
	"github.com/mobley-trent/styx-agent/internal/mcpauth"
	"github.com/mobley-trent/styx-agent/internal/mcpclient"
	"github.com/mobley-trent/styx-agent/internal/memory"
	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/netfetch"
	"github.com/mobley-trent/styx-agent/internal/parsers"
	"github.com/mobley-trent/styx-agent/internal/policy"
	"github.com/mobley-trent/styx-agent/internal/search"
	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/skillpacks"
	"github.com/mobley-trent/styx-agent/internal/skills"
	"github.com/mobley-trent/styx-agent/internal/tui"
	"github.com/mobley-trent/styx-agent/internal/update"
)

// Runner drives a built harness interactively. The default is the Bubble Tea
// TUI; tests substitute a scripted runner.
type Runner func(ctx context.Context, h *Harness) error

// Options is one harness launch.
type Options struct {
	// Engagement is the engagement file path, empty for safe mode (§7.2:
	// forgetting the flag means safe mode, never the reverse).
	Engagement string
	// ProjectDir is the project root; empty means the working directory.
	ProjectDir string
	// NonInteractive runs exactly one task in one turn with no terminal and no
	// command surface (docs/headless-ci.md §2). Task is that one task: with
	// NonInteractive set, stdin is never read and there is no second prompt.
	NonInteractive bool
	Task           string
	// OutDir is the findings export destination (docs/findings-export.md §5).
	// Empty writes nothing; set without NonInteractive it is a usage error at
	// the CLI.
	OutDir string
	// FailOn is the severity threshold --fail-on named: one of the five store
	// severities (critical, high, medium, low, info), or empty for no gate. A
	// non-empty value fails the run (exit 3) when a gated finding is at or
	// above it (docs/headless-ci.md §8).
	FailOn string
	// MaxBudget is the per-run USD ceiling --max-budget named, 0 when no cap
	// was asked for (docs/budget-cap.md). It bounds model spend only — root,
	// subagent, repair, and compaction turns alike — and a spent cap ends the
	// run as broken (exit 1) rather than as a verdict.
	MaxBudget float64
	// ScopeMode is --scope-mode. Only ScopeModeDiff is accepted: it narrows the
	// run to the targets the change declares (docs/headless-ci.md §11.2,
	// docs/api-spec-targets.md §5), and it needs an engagement, an explicit
	// base, and -n.
	ScopeMode string
	// DiffBase is --diff-base, the ref a diff-scoped run resolves to its
	// merge-base with HEAD.
	DiffBase string
	// DiffScope replaces the diff-scope computation (tests). Nil reads the
	// project's git repository.
	DiffScope func(ctx context.Context, opts diffscope.Options) (diffscope.Result, error)
	// Version is the running binary's version, shown in the status line.
	Version string
	// SourceBuild marks an unstamped (go build / go install) binary. The update
	// notifier is disabled for source builds (§12.1, §12.3).
	SourceBuild bool

	// Stdin, Stdout, and Stderr default to the process's streams.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Env reads an environment variable; nil means os.Getenv.
	Env func(string) string

	// Client replaces the DeepSeek client when non-nil (tests).
	Client model.ModelClient
	// Runner replaces the Bubble Tea program when non-nil (tests).
	Runner Runner
	// ContainerRuntime overrides the container engine factory (tests).
	ContainerRuntime func() (containerlayer.Runtime, error)
	// ContainerFirewall overrides the host-edge firewall (tests).
	ContainerFirewall containerlayer.Firewall
	// ContainerProxyAddr overrides the egress proxy's listen address. Empty
	// binds the session gateway, which is what the container can reach; tests
	// with a fake network bind loopback instead.
	ContainerProxyAddr string
	// Executor overrides exec dispatch entirely (tests): when set, no
	// container runtime is constructed.
	Executor agent.Executor
	// AllowUnverifiedImage waives session-image signature verification for an
	// operator-pinned digest. It comes only from the flag of that name, never
	// from a config key, so the choice stays per-run, explicit, and audited
	// (docs/sandbox-image.md §7).
	AllowUnverifiedImage bool
	// SandboxVerifier overrides the image verifier (tests). Nil means the
	// sigstore verifier over the embedded trusted root.
	SandboxVerifier containerlayer.ImageVerifier
	// MCPConnector overrides how MCP servers are launched (tests). Nil means
	// the stdio launcher, which runs the configured command as a subprocess.
	MCPConnector mcpclient.Connector
	// Fetcher overrides the harness-side web_fetch transport (tests). Nil
	// means the scope-checked netfetch fetcher.
	Fetcher agent.Fetcher
	// LogFetcher overrides the ssh_logs transport (tests). Nil means the
	// scope-checked netfetch fetcher.
	LogFetcher agent.LogFetcher
	// SkipModelCheck disables the first-use GET /models validation (§3.1).
	SkipModelCheck bool
	// UpdateFetcher overrides the update notifier's releases fetch (tests).
	// Nil means the default HTTP fetcher.
	UpdateFetcher update.Fetcher
	// GlobalSkillsDirs overrides the global skill roots (§8.4). Nil uses the
	// default roots (~/.agents/skills and its XDG data equivalent); an explicit
	// set replaces them, which is how tests stay hermetic.
	GlobalSkillsDirs []string
	// Now is the harness clock; nil means time.Now.
	Now func() time.Time
}

// Harness is the wired harness for one session: every component the loop needs
// plus the session log and audit trail it writes through.
type Harness struct {
	// Config is the merged global+project configuration (§10.3).
	Config *config.Config
	// Mode is the operating mode the engagement gate resolved.
	Mode policy.Mode
	// Engagement is the validated engagement, nil in safe mode.
	Engagement *engagement.Engagement
	// Engine is the single policy choke point (§6).
	Engine *policy.Engine
	// Tools is the session's tool registry.
	Tools *agent.Registry
	// Loop is the agent loop.
	Loop *agent.Loop
	// subagents is the session's delegation runner. A gate transition cancels
	// every live run through it (docs/specialist-subagents.md §6.3).
	subagents *subagent.Runner
	// runSeeds is the highest persisted run-id number per role for the current
	// session, folded from the replay at resume (docs/child-runs.md §2.3). A
	// fresh session has none, so its first run id is <role>-1. A mode switch
	// rebuilds the runner and carries these seeds across.
	runSeeds map[string]uint64
	// Prompt is the byte-stable system prompt (§3.3).
	Prompt string
	// WorkDir is the project root.
	WorkDir string
	// skillCatalog is the discovered agent-skill set (§8.4): global and
	// project skills, project shadowing global. It is fixed at build time.
	skillCatalog *skills.Catalog
	// Version is the binary version.
	Version string

	// headless marks a non-interactive run (docs/headless-ci.md). It selects
	// the line printer instead of the TUI, installs no prompt sink, and makes
	// an engagement run refuse a store another live session holds (§5.4).
	headless bool
	// task is the single task a headless run submits (§2.1).
	task string
	// failOn is the --fail-on threshold, empty when no gate was asked for
	// (docs/headless-ci.md §8).
	failOn engagementstate.Severity
	// maxBudget is the run's USD ceiling, 0 when no cap was asked for
	// (docs/budget-cap.md). The loop reads it through the harness's Spend.
	maxBudget float64
	// scopeMode is --scope-mode: "diff" runs narrowed to what the change
	// declares. diffBase is the ref named and diffBaseCommit the merge-base it
	// resolved to, which the identity line carries; diffTargets is the
	// effective pool and diffNotes what contributed nothing. diffEmpty marks a
	// change that matched no authorized target: the run ends clean having
	// scanned nothing. changedOps is the diff's operations on the narrowed
	// hosts: prompt context that authorizes nothing (docs/headless-ci.md
	// §11.2, docs/api-spec-targets.md §5.3).
	scopeMode      string
	diffBaseCommit string
	diffTargets    []string
	diffNotes      []string
	diffEmpty      bool
	changedOps     []string

	// model is the pinned model ID currently in force. /model swaps it without
	// touching the byte-stable prompt prefix (§3.1).
	model string
	// theme is the operator's /theme choice: "dark", "light", or empty for
	// the terminal-background auto-selection (§9.6). Session-scoped.
	theme string
	// usage is the session's accumulated token accounting and cost, folded
	// from every KindUsage event emitted on the bus (§3.1, §9.1).
	usage model.Usage
	cost  float64

	sessions  *sessions.Store
	audit     *audit.Writer
	container *containerlayer.Manager
	// browserDriver is the session's host browser (docs/browser-and-proxy.md
	// §3). It starts lazily on the first browser call and is torn down with the
	// session; the engagement profile outlives it.
	browserDriver *browser.Manager
	// state is the engagement's forensic record (docs/engagement-state.md).
	// Nil in safe mode, where there is no engagement to record, and replaced
	// with a fresh store on every gate activation (§7.3).
	state *engagementstate.Store
	// parsers tracks the engagement's pending-parse obligations
	// (docs/parser-tool-contracts.md §4): the scanner artifacts the harness has
	// seen and no parser has read yet. Nil in safe mode, beside the store it
	// feeds, and replaced with the store on every gate activation (§7.3).
	pendingParses *parsers.Tracker
	mcp           *mcpclient.Manager
	mcpAuth       *mcpauth.Store
	compactor     *agent.Compactor
	out           io.Writer
	// errOut is stderr: the harness's own voice and, headless, the whole
	// transcript (docs/headless-ci.md §6.1). stdout stays the answer alone.
	errOut io.Writer
	// outDir is the --out directory a non-interactive run writes its findings
	// export into (docs/findings-export.md §5). Empty means no export.
	outDir string
	now    func() time.Time
	warned bool
	// updateNotified records that the notifier has emitted its one notice for
	// this session, so a second CheckForUpdate never re-renders it.
	updateNotified bool

	// provider is the per-provider deferred client pool, or nil when a client
	// was injected (tests). It reports each provider's health (§1, §5).
	provider *providerPool
	// env reads an environment variable; stored so /status can report
	// credential presence without exposing a value.
	env func(string) string
	// unpriced records that at least one turn was produced by a model with no
	// configured rate, so the cost readout says cost — rather than $0.0000.
	unpriced bool

	// Wired once at Build and reused across mode switches.
	client       model.ModelClient
	memory       string
	mcpConnector mcpclient.Connector
	execOverride agent.Executor
	// allowUnverifiedImage is the --allow-unverified-image waiver, and
	// sandboxVerifier is the image verifier (tests), nil meaning sigstore over
	// the embedded root (docs/sandbox-image.md §6–§7).
	allowUnverifiedImage bool
	sandboxVerifier      containerlayer.ImageVerifier
	runtimeFactory       func() (containerlayer.Runtime, error)
	firewall             containerlayer.Firewall
	proxyAddr            string
	fetcher              agent.Fetcher
	logFetcher           agent.LogFetcher
	// searchProvider is the session's web-search provider, built once from
	// EXA_API_KEY (docs/web-search-and-osint.md §3). The key is read once and
	// never rendered. It carries the session cache, so a repeated query is
	// answered here and never reaches the provider (§9).
	searchProvider search.Provider
	// notifier is the opt-out update notifier, or nil when it is disabled
	// (config, env, source build, or an engagement active at startup) (§12.3).
	notifier *update.Notifier

	mu              sync.Mutex
	session         *sessions.Session
	messages        []model.Message
	engagementStart time.Time
	notesWritten    bool
	// packs is the harness-decided pack selection for the current prefix. It
	// is resolved at session start / gate activation and cached: the prefix is
	// never swapped mid-session (§8.2), and the status bar reads it every frame.
	packs skillpacks.Selection
	ui    func(sessions.Event)
	// backlog holds the MCP lifecycle events emitted before a front end
	// attached, so session start is not silent: those transitions (§5.5) are
	// emitted during Build, before the TUI or the headless printer exists. A
	// UI installed by setUI receives them first, in order. It is bounded, and
	// dropped once a UI has attached.
	backlog    []sessions.Event
	uiAttached bool
	// ask is the live operator-interaction sink (the TUI's inline cards). Nil
	// means no interactive operator is attached, and guarded actions take
	// their safe default: deny, reject, or no plan.
	ask func(tui.PromptMsg)
	// submitter runs a user turn on the interactive session. The TUI wires its
	// busy-guarded submit here, so a slash command like /<skill-name> can start
	// a turn without blocking the UI. Nil means no interactive session.
	submitter func(string)
}

// Run builds the harness and hands it to the runner. Safety-critical startup
// failures are fatal: an unparseable config or a refused/stale engagement file
// refuses to start rather than run degraded. A provider that cannot be reached
// or a missing API key is not fatal — the harness starts, and the first action
// that needs the provider fails on demand with an actionable, recoverable
// error (§1 "fail on demand").
func Run(ctx context.Context, opts Options) error {
	if opts.NonInteractive && strings.TrimSpace(opts.Task) == "" {
		return errors.New("styx: a non-interactive run needs one task")
	}
	if strings.TrimSpace(opts.OutDir) != "" && !opts.NonInteractive {
		return errors.New("styx: --out needs a non-interactive run")
	}
	if strings.TrimSpace(opts.FailOn) != "" && !opts.NonInteractive {
		return errors.New("styx: --fail-on needs a non-interactive run")
	}
	if opts.MaxBudget > 0 && !opts.NonInteractive {
		return errors.New("styx: --max-budget needs a non-interactive run")
	}
	h, err := Build(ctx, opts)
	if err != nil {
		return err
	}
	defer func() { _ = h.Close() }()

	runner := opts.Runner
	if runner == nil {
		runner = runTUI
		if opts.NonInteractive {
			runner = runHeadless
		}
	}
	return runner(ctx, h)
}

// Build wires a harness without running it. It is the seam tests use to assert
// wiring decisions (mode, overlay precedence, refusal behavior) without a
// terminal or a network.
func Build(ctx context.Context, opts Options) (*Harness, error) {
	env := opts.Env
	if env == nil {
		env = os.Getenv
	}
	out := opts.Stdout
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.Stderr
	if errOut == nil {
		errOut = os.Stderr
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	// The severity gate's threshold is one of the store's five severities
	// (docs/headless-ci.md §8.4); anything else refuses to start rather than
	// silently gating nothing.
	failOn, gateOK := findingsexport.Threshold(strings.TrimSpace(opts.FailOn))
	if strings.TrimSpace(opts.FailOn) != "" && !gateOK {
		return nil, fmt.Errorf("styx: --fail-on %q: want critical, high, medium, low, or info", opts.FailOn)
	}

	workDir := strings.TrimSpace(opts.ProjectDir)
	if workDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("styx: determine working directory: %w", err)
		}
		workDir = wd
	}

	// Configuration: built-in defaults, then global, then project (§10.3).
	cfg, err := config.Load(config.DefaultGlobalPath(), config.ProjectPath(workDir))
	if err != nil {
		return nil, err
	}

	// The STYX_BASE_URL testing shim is subject to the endpoint scheme rule
	// too (docs/providers-and-routing.md §2.2, §2.4).
	if override := strings.TrimSpace(env("STYX_BASE_URL")); override != "" {
		if _, ok := cfg.ProviderByName(config.DefaultProviderName); ok {
			if err := config.ValidateProviderBaseURL(override); err != nil {
				return nil, fmt.Errorf("styx: STYX_BASE_URL: %w", err)
			}
		}
	}

	// A budgeted run must be able to price every turn it makes, so a model with
	// no configured rate refuses here — before the container is created
	// (docs/budget-cap.md §2.1). A run without a cap never asks.
	if err := checkBudgetModel(cfg, opts.MaxBudget); err != nil {
		return nil, err
	}

	// The scope flags are validated before anything runs, so a combination that
	// cannot be honoured is a usage refusal rather than a silently ignored
	// flag (docs/headless-ci.md §11.2).
	if err := checkScopeOptions(opts); err != nil {
		return nil, err
	}

	// Engagement gate: strict, refuse-to-start validation (§7.2). The launch
	// door and the in-session /engagement door run exactly this gate.
	var eng *engagement.Engagement
	if path := strings.TrimSpace(opts.Engagement); path != "" {
		eng, err = loadEngagement(ctx, path, now)
		if err != nil {
			return nil, fmt.Errorf("styx: refusing to start: %w", err)
		}
	}

	// Diff scope narrows the pool to what the change declares
	// (docs/headless-ci.md §11.2, docs/api-spec-targets.md §5). It is computed
	// before the first turn and before the container exists, and it writes
	// nothing: another session's engagement store is untouched, and a refusal
	// costs no container. The result can only remove targets from the pool.
	var scope *diffscope.Result
	if strings.TrimSpace(opts.ScopeMode) != "" {
		reader := opts.DiffScope
		if reader == nil {
			reader = diffscope.Compute
		}
		result, err := reader(ctx, diffscope.Options{
			Root:       workDir,
			Base:       opts.DiffBase,
			Engagement: eng,
		})
		if err != nil {
			return nil, fmt.Errorf("styx: refusing to start: %w", err)
		}
		scope = &result
		eng = eng.Narrow(result.Targets)
	}

	// Project memory (§10.2): absent is fine, malformed is not our call.
	mem, err := memory.Load(workDir)
	if err != nil {
		return nil, err
	}

	// Agent skills (§8.4): global roots then the project directory, project
	// shadowing global by name. A present-but-malformed SKILL.md refuses to
	// start rather than silently dropping a skill the operator expects.
	globalSkills := opts.GlobalSkillsDirs
	if globalSkills == nil {
		globalSkills = skills.GlobalDirs(env)
	}
	catalog, err := skills.Discover(globalSkills, skills.ProjectDir(workDir))
	if err != nil {
		return nil, err
	}

	// The model client is deferred (§1 "fail on demand"): provider resolution
	// and its GET /models check move to the first turn, so an unreachable
	// provider or a missing key no longer refuses to start.
	client, provider := modelClient(cfg, opts, env)

	// The audit trail is per session, in the project dir, operator-owned
	// (§7.5). Its write failures deny calls, never run unlogged.
	auditWriter, err := audit.OpenSession(workDir, audit.WithClock(now))
	if err != nil {
		return nil, err
	}

	store := sessions.NewStore("", sessions.WithClock(now))
	session, err := store.Open(workDir)
	if err != nil {
		_ = auditWriter.Close()
		return nil, err
	}

	factory := opts.ContainerRuntime
	if factory == nil {
		factory = func() (containerlayer.Runtime, error) { return containerlayer.NewDocker() }
	}

	h := &Harness{
		Config:       cfg,
		Engagement:   eng,
		WorkDir:      workDir,
		Version:      opts.Version,
		sessions:     store,
		audit:        auditWriter,
		out:          out,
		errOut:       errOut,
		headless:     opts.NonInteractive,
		task:         strings.TrimSpace(opts.Task),
		failOn:       failOn,
		maxBudget:    opts.MaxBudget,
		outDir:       strings.TrimSpace(opts.OutDir),
		now:          now,
		session:      session,
		client:       client,
		provider:     provider,
		env:          env,
		memory:       mem,
		model:        cfg.Model,
		skillCatalog: catalog,
		mcpConnector: opts.MCPConnector,
		execOverride: opts.Executor,

		allowUnverifiedImage: opts.AllowUnverifiedImage,
		sandboxVerifier:      opts.SandboxVerifier,
		runtimeFactory:       factory,
		firewall:             opts.ContainerFirewall,
		proxyAddr:            opts.ContainerProxyAddr,
		fetcher:              opts.Fetcher,
		logFetcher:           opts.LogFetcher,
	}
	h.compactor = h.newCompactorFor(cfg.Model)
	// Remote MCP authorizations live per project, outside the repository, and
	// every authorize/refresh/revoke is audited through the session trail
	// (docs/mcp-remote-and-oauth.md §6, §9).
	h.mcpAuth = mcpauth.NewStore(workDir, mcpauth.WithClock(now), mcpauth.WithAudit(h.recordAuth))
	if eng != nil {
		h.engagementStart = now()
	}
	// The narrowing is recorded before anything runs: the effective pool, the
	// base commit it came from, and what contributed nothing. An unlogged
	// scope decision refuses the run (docs/headless-ci.md §11.2).
	if scope != nil {
		h.scopeMode = ScopeModeDiff
		h.diffBaseCommit = scope.ShortBase()
		h.diffTargets = scope.TargetNames()
		h.diffNotes = scope.Notes
		h.diffEmpty = eng == nil || eng.Scope().Empty()
		h.changedOps = scope.Changed
		if err := h.auditDiffScope(*scope); err != nil {
			h.mu.Lock()
			h.Engagement = nil
			h.mu.Unlock()
			_ = h.Close()
			return nil, err
		}
	}
	if err := h.configure(); err != nil {
		// The session never ran, so it leaves no engagement notes behind: the
		// resources are released, not the record of a run that did not happen.
		h.mu.Lock()
		h.Engagement = nil
		h.mu.Unlock()
		_ = h.Close()
		return nil, err
	}

	// An engagement gate activation is a session event (§4.3, §7.2).
	if eng != nil {
		h.emit(sessions.Event{Kind: sessions.KindEngagement, Engagement: eng.Name()})
	}

	// The update notifier is gated at build time by config, env, source build,
	// and engagement state (§12.3). When it is not permitted, no notifier is
	// constructed and nothing ever fetches.
	gate := update.Gate{
		ConfigEnabled:  cfg.UpdateNotifier,
		SourceBuild:    opts.SourceBuild,
		Engagement:     eng != nil,
		NonInteractive: opts.NonInteractive,
		Env:            env,
	}
	if gate.Active() {
		h.notifier = update.NewNotifier(opts.Version, opts.UpdateFetcher)
	}
	return h, nil
}

// checkBudgetModel refuses a budgeted run against a model styx cannot price
// (docs/budget-cap.md §2.1, §6). A model with none of the three rates set has
// no price to bill, so --max-budget against it would be a ceiling nobody
// enforces; the refusal lands before the container exists, naming the model and
// the keys to set. A run without a cap is unaffected.
func checkBudgetModel(cfg *config.Config, maxBudget float64) error {
	if maxBudget <= 0 {
		return nil
	}
	var unpriced []string
	for _, id := range cfg.ReachableModels() {
		m, ok := cfg.ModelByID(id)
		if !ok {
			return fmt.Errorf("--max-budget needs a priced model, and %q is not in the pinned model set", id)
		}
		if !m.Priced() {
			unpriced = append(unpriced, m.ID)
		}
	}
	if len(unpriced) > 0 {
		quoted := make([]string, len(unpriced))
		for i, id := range unpriced {
			quoted[i] = fmt.Sprintf("%q", id)
		}
		return fmt.Errorf("--max-budget cannot price model(s) %s: set input_per_million, output_per_million, or cache_hit_per_million for each in the config", strings.Join(quoted, ", "))
	}
	return nil
}

// loadEngagement is the engagement gate's single implementation (§7.2). Both
// doors — the launch flag and the in-session /engagement command — call it, so
// they share one validation and one refusal.
func loadEngagement(ctx context.Context, path string, now func() time.Time) (*engagement.Engagement, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("engagement: a file path is required")
	}
	return engagement.Load(ctx, path, engagement.WithClock(now))
}

// configure (re)builds everything that depends on the current mode: the
// system prompt, the policy engine, the container egress rules, the network
// tooling, the tool registry, and the loop. Build calls it once; an engagement
// activation or a /mode teardown calls it again, so the scope summary and the
// egress allowlist are torn down and rebuilt with the mode (§7.3).
func (h *Harness) configure() error {
	h.mu.Lock()
	eng := h.Engagement
	seeds := h.runSeeds
	h.mu.Unlock()

	mode := policy.ModeSafe
	if eng != nil {
		mode = policy.ModeEngagement
	}

	// External capabilities through one gate (§5.5): MCP servers are launched
	// per project, and their connected state is part of pack detection (an RE
	// MCP server activates the RE pack, §8.2). The manager is created once and
	// reused across mode switches; a failed launch is a visible lifecycle
	// event, never a startup refusal.
	mcpManager := h.ensureMCP()

	// Which image the session runs, and whether it is the image whose trust is
	// compiled into this binary (docs/sandbox-image.md §5, §7). A reference the
	// harness cannot verify refuses here, before anything is pulled.
	image, official, err := h.sessionImage()
	if err != nil {
		return err
	}

	// Pack detection is resolved once, here, and cached: injection happens at
	// session start / gate activation and the byte-stable prefix is never
	// swapped mid-session (§8.2).
	selection := skillpacks.Select(h.packDetection(mode))
	prompt, err := agent.BuildSystemPrompt(agent.PromptInput{
		Mode:       mode,
		Engagement: engagementContext(eng, h.changedOps),
		Memory:     h.memory,
		Packs:      selection.Detection,
		Sandbox:    h.promptToolset(official),
	})
	if err != nil {
		return err
	}

	// The policy engine: one choke point, scope and ROE from the gate (§6).
	engineOpts := []policy.Option{
		policy.WithProjectRules(h.Config.Rules),
		policy.WithClock(h.now),
	}
	if eng != nil {
		engineOpts = append(engineOpts,
			policy.WithScope(eng.Scope()),
			policy.WithROE(eng.ROE()),
		)
	}
	engine, err := policy.NewEngine(mode, engineOpts...)
	if err != nil {
		return err
	}

	// Exec tools run in a per-session container (§5.2). The manager starts the
	// container lazily, on the first exec, so a session that never runs a
	// command never touches Docker. A mode switch replaces the manager and
	// tears the old session's egress rules down (§7.3).
	var container *containerlayer.Manager
	var exec agent.Executor
	if h.execOverride != nil {
		exec = h.execOverride
	} else {
		// An engagement's interception proxy needs its CA and the session's
		// capture before the container exists (§4.4, §4.5). A CA that cannot
		// be opened refuses the activation rather than running MITM the
		// container cannot trust.
		intercept, err := h.interception(eng)
		if err != nil {
			return err
		}
		container = containerlayer.NewManager(containerlayer.ManagerOptions{
			RuntimeFactory: h.runtimeFactory,
			Image:          image,
			// Verification runs before the image is pulled, and the started
			// image's own declaration must agree with the binary
			// (docs/sandbox-image.md §6).
			Verifier:     h.imageVerifier(image, official),
			CheckToolset: officialToolsetCheck(official),
			Workspace:    h.WorkDir,
			Allowed:      allowedEgress(eng, h.Config),
			Pins:         namePins(eng),
			Firewall:     h.firewall,
			ProxyAddr:    h.proxyAddr,
			Interception: intercept,
			Auditor:      proxyAuditor{h: h},
			OnStart: func(info containerlayer.SessionInfo) {
				h.emitIsolation(info)
			},
		})
		exec = container
	}

	fetcher, logFetcher := h.networkTooling(eng)

	// The host browser (docs/browser-and-proxy.md §3): a pinned Chromium behind
	// the session proxy, one per session, lazy. It is constructed here — after
	// the container that supplies its proxy URL — and torn down with the
	// session; the engagement's profile outlives it.
	browserTooling, browserDriver := h.browserTools(container, eng)

	// Engagement state is the per-engagement forensic record (spec §10; the
	// model is docs/engagement-state.md). It is opened per activation and
	// closed when the mode changes. A document whose schema version this build
	// cannot read refuses to start, like any other unreadable record; a store
	// another live session holds is not an error — this session reads it, and
	// the digest says writes are unavailable.
	stateStore, err := h.openStateStore(eng)
	if err != nil {
		if container != nil {
			_ = container.Close()
		}
		return err
	}

	// A headless run must be the only writer on its engagement: a store another
	// live session holds opens read-only, and a CI scan that records nothing
	// while exiting successfully is the worst outcome a pipeline can be handed
	// (docs/headless-ci.md §5.4). Interactive keeps the readable store, whose
	// digest says the state is locked and a human can act on it.
	if h.headless && stateStore != nil && !stateStore.Writable() {
		if container != nil {
			_ = container.Close()
		}
		_ = stateStore.Close()
		return fmt.Errorf("refusing to start: engagement state is locked by %s; a headless run records nothing while another session holds it", stateStore.Holder())
	}

	// The pending-parse watch arrives with the store: an engagement's artifacts
	// are its evidence, and the harness tracks which of them no parser has read
	// (docs/parser-tool-contracts.md §4). Safe mode has neither. The artifact
	// directory and its gitignore entry are prepared here — the prompt routes
	// scanner output there, so an engagement whose project cannot hold it is a
	// refusal at activation rather than a surprise mid-engagement.
	var pendingParses *parsers.Tracker
	if stateStore != nil {
		if err := parsers.PrepareWorkspace(h.WorkDir); err != nil {
			if container != nil {
				_ = container.Close()
			}
			return err
		}
		pendingParses = parsers.NewTracker(h.WorkDir).WithClock(h.now)
		// Every exec is observed for the two detections §4 describes: the argv
		// sniff, and the artifact the run leaves in `.styx/out/`.
		if exec != nil {
			exec = parsers.Observer{Inner: exec, Tracker: pendingParses}
		}
	}

	baseTools := []agent.Tool{
		agent.ReadFileTool(h.WorkDir),
		agent.WriteFileTool(h.WorkDir),
		agent.EditFileTool(h.WorkDir),
		agent.GlobTool(h.WorkDir),
		agent.GrepTool(h.WorkDir),
		agent.BashTool(exec),
		agent.CodeExecTool(exec),
		agent.WebFetchTool(fetcher),
		agent.SSHLogsTool(logFetcher),
		// Web search reaches a provider host the engagement does not
		// authorize, so it carries no scope targets and is gated per call by
		// roe.osint_allowed (ADR-0018, docs/web-search-and-osint.md §4). The
		// key is read from the environment once, here; its absence fails the
		// first search, not the session.
		agent.WebSearchTool(h.webSearchProvider()),
		agent.ProposePlanTool(),
		// The state tools are registered in both modes: the default rule table
		// denies them in safe mode (there is no store to touch) and allows them,
		// audited, in engagement mode (docs/engagement-state.md §7).
		agent.StateQueryTool(stateStoreHandle(stateStore)),
		agent.StateUpdateTool(stateStoreHandle(stateStore)),
		// The attack-path suggestion is read-only and gated exactly like the
		// state tools: denied in safe mode, allowed and audited in engagement
		// mode (docs/attack-paths.md §6). It reads the ROE at call time for the
		// one policy input the computation needs: whether a finding target's
		// terminal exploit step may be priced (§7).
		agent.AttackPathTool(stateStoreHandle(stateStore), func() bool {
			_, eng := h.modeAndEngagement()
			return eng != nil && eng.ROE().ExploitAllowed
		}),
		// The ranked exploitation plan is the same kind of read: denied in safe
		// mode, allowed and audited in engagement mode, advised and never
		// scheduled (docs/exploitation-phase.md §4). It reads the ROE at call
		// time for the one policy input the ranking takes: whether the terminal
		// exploit step may be priced.
		agent.ExploitPlanTool(stateStoreHandle(stateStore), func() bool {
			_, eng := h.modeAndEngagement()
			return eng != nil && eng.ROE().ExploitAllowed
		}),
	}
	// The six parser tools are registered the same way, and gated the same way:
	// a parse writes engagement state, so safe mode denies it
	// (docs/parser-tool-contracts.md §9).
	baseTools = append(baseTools, agent.ParserTools(h.WorkDir, stateStoreHandle(stateStore), pendingParses)...)
	// `api_spec_load` reads a declaration rather than scanner output, but it is
	// gated the same way: safe mode denies it (there is no pool to check a
	// declaration against and no store for the host it declares) and engagement
	// mode allows it, audited (docs/api-spec-targets.md §8, ADR-0014). Its
	// usable servers are resolved once here and pinned for the session through
	// the container's authoritative resolver.
	var apiScope apispec.Scope
	var apiPool []string
	if eng != nil {
		apiScope = eng.Scope()
		apiPool = eng.Targets()
	}
	baseTools = append(baseTools, agent.APISpecTool(agent.APISpecOptions{
		Workspace: h.WorkDir,
		Store:     stateStoreHandle(stateStore),
		Scope:     apiScope,
		Resolver:  engagement.DefaultResolver,
		Pool:      apiPool,
		Pin:       declaredPins(container),
		Audit:     h.apiSpecAudit,
	}))
	// The six browser tools are registered in both modes. The rule table
	// prompts for them, and engagement scope widens an in-scope navigate
	// (docs/browser-and-proxy.md §6).
	baseTools = append(baseTools, browserTooling...)
	// The three proxy tools are registered in both modes too: the rule table
	// denies proxy_history and proxy_exchange in safe mode and prompts for
	// proxy_replay, which engagement scope widens only for an in-scope url
	// (docs/browser-and-proxy.md §6). They read and replay the session's
	// capture and never start the session.
	baseTools = append(baseTools, agent.ProxyTools(proxyToolsAdapter{container: container})...)

	// The skill tool is exposed only for skills whose frontmatter carries
	// model-invocation metadata (§8.4). No invocable skill means no tool.
	if skillTool, ok := agent.SkillTool(h.skillCatalog); ok {
		baseTools = append(baseTools, skillTool)
	}

	// MCP tools join the session registry as ordinary descriptors — same
	// validation, same policy engine, same audit. The manager was created
	// above, before prompt assembly, because its connected state feeds pack
	// detection.
	baseTools = append(baseTools, h.mcpTools(mcpManager)...)

	// Apply the active packs' allowlist deltas (§8.1): a tool a pack's delta
	// classifies is tagged so the ROE hard limits bind to it — red-team exploit
	// tooling (exploit_allowed) and RE sample detonation (destructive).
	applyPackTags(baseTools, selection)

	base, err := agent.NewRegistry(baseTools...)
	if err != nil {
		if container != nil {
			_ = container.Close()
		}
		return err
	}

	// Delegation is a tool (§4.2). The runner draws each subagent's allowlist
	// from the base registry — never the delegation tool — and reuses the
	// session's loop options, so a nested run is governed by the same policy
	// engine, audit trail, operator, and container as the main loop.
	dispatcher := subagent.New(subagent.Config{
		Client:       h.client,
		Registry:     base,
		Engine:       engine,
		Audit:        h.audit,
		Options:      h.loopOptions(),
		Emit:         h.emit,
		ModelForRole: h.routeModel,
		CompactorFor: h.newCompactorFor,
		ExploitAllowed: func() bool {
			_, eng := h.modeAndEngagement()
			return eng != nil && eng.ROE().ExploitAllowed
		},
		// The frame a specialist run is stamped with is rendered from the same
		// context the main prompt's §7.4 summary renders, so the two can never
		// disagree (docs/specialist-subagents.md §4).
		Engagement: func() *agent.EngagementContext {
			_, eng := h.modeAndEngagement()
			return engagementContext(eng, nil)
		},
	})
	dispatcher.Seed(seeds)
	dispatchTool := agent.DispatchSubagentTool(dispatcher)
	dispatchTool.Description = subagent.ToolDescription()

	tools, err := agent.NewRegistry(append(append([]agent.Tool(nil), baseTools...), dispatchTool)...)
	if err != nil {
		if container != nil {
			_ = container.Close()
		}
		return err
	}

	// Turn content the loop delivers at a turn boundary reaches the main loop
	// only: a subagent consumes state through state_query and reports to the
	// parent, which carries the view (docs/engagement-state.md §8). The
	// engagement digest and, for an operator-pinned image, the toolset it
	// declares share the seam because both are facts that become knowable
	// mid-session (docs/sandbox-image.md §9).
	loopOpts := h.loopOptions()
	var digests sandboxDigests
	if stateStore != nil {
		digests = append(digests, stateDigest{store: stateStore, pending: pendingParses})
	}
	if !official && container != nil {
		digests = append(digests, &toolsetDigest{container: container})
	}
	switch len(digests) {
	case 1:
		loopOpts = append(loopOpts, agent.WithStateDigest(digests[0]))
	case 2:
		loopOpts = append(loopOpts, agent.WithStateDigest(digests))
	}

	old := h.container
	oldState := h.state
	oldBrowser := h.browserDriver

	h.mu.Lock()
	h.Mode = mode
	h.Prompt = prompt
	h.Engine = engine
	h.Tools = tools
	h.subagents = dispatcher
	h.packs = selection
	h.container = container
	h.browserDriver = browserDriver
	h.state = stateStore
	h.pendingParses = pendingParses
	h.Loop = agent.NewLoop(h.client, tools, engine, h.audit, prompt, loopOpts...)
	h.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	if oldBrowser != nil {
		// A mode switch stops the browser and flushes its session, while the
		// engagement profile and CA stay (§7).
		_ = oldBrowser.Close()
	}
	if oldState != nil {
		_ = oldState.Close()
	}
	return nil
}

// openStateStore opens the engagement's state store (docs/engagement-state.md
// §1). Safe mode has no engagement, so it has no store: the tools answer that
// there is no engagement state, and the rule table denies them first anyway.
func (h *Harness) openStateStore(eng *engagement.Engagement) (*engagementstate.Store, error) {
	if eng == nil {
		return nil, nil
	}
	return engagementstate.Open(h.WorkDir, eng.Name(),
		engagementstate.WithClock(h.now),
		engagementstate.WithSession(h.SessionID()))
}

// stateStoreHandle adapts a concrete store to the state tools' seam. A nil
// store becomes a nil interface rather than a typed nil, so the handlers' "no
// engagement state" guard is what answers in safe mode rather than a nil
// dereference.
func stateStoreHandle(store *engagementstate.Store) agent.StateStore {
	if store == nil {
		return nil
	}
	return store
}

// stateDigest adapts the engagement-state store to the loop's digest seam
// (docs/engagement-state.md §8): the store owns when a digest is due, the loop
// owns where it goes. The pending-parse obligations ride the same digest
// (docs/parser-tool-contracts.md §4): an obligation appearing or clearing is a
// digest-worthy change on its own, and its lines are appended to the store's
// body, which is what makes the directive reach the model in the turn after
// detection.
//
// It is wired to the main loop only — a subagent gets no digest — and it holds
// the store the loop was built with, so an in-flight turn cannot be retargeted
// by a concurrent mode switch.
type stateDigest struct {
	store   *engagementstate.Store
	pending *parsers.Tracker
}

// Digest implements agent.StateDigest.
func (d stateDigest) Digest(force bool) (string, bool) {
	if d.store == nil {
		return "", false
	}
	if d.pending != nil {
		d.pending.Reconcile()
		force = force || d.pending.Due()
	}
	body, due := d.store.Digest(force)
	if !due {
		return "", false
	}
	if d.pending == nil {
		return body, true
	}
	if lines := d.pending.Lines(); len(lines) > 0 {
		body = body + "\n" + strings.Join(lines, "\n")
	}
	d.pending.Surfaced()
	return body, true
}

// ensureMCP returns the session's MCP manager, creating and starting it on
// first use (§5.5). A project that configures no servers gets no manager, so a
// session that uses none never launches a subprocess. It is created once and
// reused: MCP servers are not mode-dependent, so a mode switch must not
// relaunch them.
func (h *Harness) ensureMCP() *mcpclient.Manager {
	servers := h.Config.MCP.Enabled()
	if len(servers) == 0 {
		return nil
	}

	h.mu.Lock()
	if h.mcp != nil {
		manager := h.mcp
		h.mu.Unlock()
		return manager
	}
	h.mu.Unlock()

	opts := []mcpclient.Option{mcpclient.WithEmitter(func(ev mcpclient.Event) {
		h.emit(sessions.Event{
			Kind:   sessions.KindMCP,
			Server: ev.Server,
			Status: string(ev.Status),
			Detail: ev.Detail,
		})
	})}
	if h.mcpConnector != nil {
		opts = append(opts, mcpclient.WithConnector(h.mcpConnector))
	}
	manager := mcpclient.New(opts...)

	configured := make([]mcpclient.Server, 0, len(servers))
	for _, s := range servers {
		srv := mcpclient.Server{
			Name:             s.Name,
			Command:          s.Command,
			Args:             s.Args,
			Env:              s.Env,
			URL:              s.URL,
			TokenEnv:         s.TokenEnv,
			Timeout:          s.Timeout,
			ConnectTimeout:   s.ConnectTimeout,
			MaxResponseBytes: s.MaxResponseBytes,
			MaxRetries:       s.MaxRetries,
		}
		if s.IsHTTP() && s.Auth == config.AuthOAuth {
			// The handler hands out the stored token source and never starts a
			// flow from a session (ADR-0020). An absent grant leaves the request
			// unauthenticated, so its 401 is auth_required (§5, §9).
			srv.OAuth = h.mcpAuth.Handler(s.Name, s.URL)
		}
		configured = append(configured, srv)
	}
	// A remote server that answers 401 is `auth_required` and the session
	// proceeds (docs/mcp-remote-and-oauth.md §5). Nothing here starts an
	// authorization flow, so `-n` needs no branch: a headless run reports the
	// state through the same lifecycle events and tool errors (§8, ADR-0020).
	// The servers are launched against a process-lifetime context, not the
	// build call's: a server session outlives any single request, and its
	// lifetime is bounded by Manager.Close at session end.
	manager.Start(context.Background(), configured)

	h.mu.Lock()
	h.mcp = manager
	h.mu.Unlock()
	return manager
}

// mcpTools adapts the manager's currently-connected tools into agent tools
// (§5.5). A server that has dropped contributes no tools, so a rebuilt
// registry never advertises a dead server's capabilities.
func (h *Harness) mcpTools(manager *mcpclient.Manager) []agent.Tool {
	if manager == nil {
		return nil
	}
	var sources []agent.MCPToolSource
	for _, tool := range manager.Tools() {
		server, name := tool.Server, tool.Name
		sources = append(sources, agent.MCPToolSource{
			Name:        tool.Namespaced(),
			Description: tool.Description,
			Parameters:  tool.Schema,
			Call: func(ctx context.Context, args map[string]any) (string, error) {
				return manager.Call(ctx, server, name, args)
			},
		})
	}
	return agent.MCPTools(sources...)
}

// loopOptions are the loop options shared by every mode's loop.
func (h *Harness) loopOptions() []agent.LoopOption {
	opts := []agent.LoopOption{
		agent.WithModelResolver(h.currentModel),
		agent.WithClock(h.now),
		agent.WithEmitter(h.emit),
		agent.WithIsolationProvider(func() audit.Isolation { return h.isolation() }),
		agent.WithCompactor(h.compactor),
	}
	// A budgeted run installs the spend reader here, so subagent loops — built
	// from these same options — check the same ceiling, and an unbudgeted run
	// installs nothing (docs/budget-cap.md §4).
	if h.budgeted() {
		opts = append(opts, agent.WithBudget(h))
	}
	if h.headless {
		// No operator is attached, and that is structural rather than a special
		// case in the operator adapter: the loop resolves every prompt to a
		// deny carrying no-operator, applies a diff only when the call was
		// already allowed, and never pre-approves a plan
		// (docs/headless-ci.md §3, §4). Subagent loops reuse these options.
		return append(opts, agent.WithNoOperator())
	}
	return append(opts,
		agent.WithPrompter(operator{h}),
		agent.WithDiffReviewer(operator{h}),
		agent.WithPlanApprover(operator{h}),
	)
}

// routeModel resolves a role's model at call time: an explicit route, else the
// current root model (docs/providers-and-routing.md §4.1).
func (h *Harness) routeModel(role string) string {
	if id, ok := h.Config.Routing[role]; ok && id != "" {
		return id
	}
	return h.currentModel()
}

// summarizerModel resolves the summarizer role's model: an explicit route,
// else the current root model.
func (h *Harness) summarizerModel() string { return h.routeModel("summarizer") }

// modelWindow returns a configured model's context window, zero when unknown.
func (h *Harness) modelWindow(id string) int {
	if m, ok := h.Config.ModelByID(id); ok {
		return m.ContextWindow
	}
	return 0
}

// newCompactorFor builds a compactor sized to one run's model window with its
// summarizer input clipped at min(run, summarizer) (§4.5). Instances are cheap
// and stateless, so each run gets its own.
func (h *Harness) newCompactorFor(modelID string) *agent.Compactor {
	return agent.NewCompactor(agent.CompactionSettings{
		Mode:             h.Config.Compaction.Mode,
		Threshold:        h.Config.Compaction.Threshold,
		KeepTurns:        h.Config.Compaction.KeepTurns,
		ContextWindow:    h.modelWindow(modelID),
		SummarizerWindow: h.modelWindow(h.summarizerModel()),
	}, agent.NewDynamicModelSummarizer(h.client, h.summarizerModel, agent.WithSummarizerUsageEmitter(h.emit)), nil)
}

// Spend reports the run's accumulated model spend and the ceiling it is
// measured against: the loop's budget reader (docs/budget-cap.md §4). It reads
// the same accumulator the status bar and the summary do, so the ceiling can
// never disagree with the spend the operator sees.
func (h *Harness) Spend() (spent, ceiling float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cost, h.maxBudget
}

// budgetCap is the run's USD ceiling, 0 when no cap was asked for.
func (h *Harness) budgetCap() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.maxBudget
}

// budgeted reports whether this run carries a USD ceiling. An unbudgeted run
// installs no spend reader, so the loop's seam appends nothing and refuses
// nothing: its transcript and its exit paths are byte-for-byte unaffected.
func (h *Harness) budgeted() bool { return h.budgetCap() > 0 }

// currentModel is the pinned model ID in force, safe to read from a running
// loop or the UI goroutine.
func (h *Harness) currentModel() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.model
}

// networkTooling returns the scope-checked fetchers for the current mode. The
// production fetcher re-resolves every destination and refuses anything outside
// the engagement's pinned scope; safe mode passes no scope, where the policy
// prompt is the guard.
func (h *Harness) networkTooling(eng *engagement.Engagement) (agent.Fetcher, agent.LogFetcher) {
	if h.fetcher != nil || h.logFetcher != nil {
		return h.fetcher, h.logFetcher
	}
	var scope netfetch.Scope
	if eng != nil {
		scope = eng.Scope()
	}
	f := netfetch.New(netfetch.Options{Scope: scope})
	return f, f
}

// webSearchProvider returns the session's web-search provider, built once on
// first use (docs/web-search-and-osint.md §3). EXA_API_KEY is read here and
// nowhere else; its absence is not a startup refusal, so the first search
// fails naming the variable (fail on demand). The client is wrapped in the
// session cache here, so the cache lives as long as the harness and every tool
// build of the session — a mode switch included — shares it (§9).
func (h *Harness) webSearchProvider() search.Provider {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.searchProvider == nil {
		h.searchProvider = search.Cached(search.ExaFromEnv())
	}
	return h.searchProvider
}

// ActivateEngagement runs the in-session door of the engagement gate (§7.2):
// the same validation and refusal as the launch flag. On success it injects the
// scope summary into the system prompt and rebuilds the engine, registry, and
// egress allowlist for engagement mode. It refuses when an engagement is
// already active — return to safe mode with /mode first.
func (h *Harness) ActivateEngagement(ctx context.Context, path string) error {
	h.mu.Lock()
	active := h.Engagement != nil
	h.mu.Unlock()
	if active {
		return errors.New("an engagement is already active; run /mode safe before activating another")
	}

	eng, err := loadEngagement(ctx, path, h.now)
	if err != nil {
		return err
	}

	// The gate transition cancels every live run: a run never survives a
	// change to the authorization it was dispatched under (§6.3).
	h.cancelSubagentRuns("engagement changed")

	h.mu.Lock()
	h.Engagement = eng
	h.mu.Unlock()
	if err := h.configure(); err != nil {
		// Roll back to safe mode if the rebuild fails, so the harness never
		// sits in engagement mode with stale enforcement.
		h.mu.Lock()
		h.Engagement = nil
		h.mu.Unlock()
		_ = h.configure()
		return fmt.Errorf("styx: engagement activation failed: %w", err)
	}

	// A new activation is a new engagement with its own notes to write at
	// its end. The switch that got here tore the previous one down and set
	// notesWritten, so the flag is reset for the engagement that is starting.
	h.mu.Lock()
	h.engagementStart = h.now()
	h.notesWritten = false
	h.mu.Unlock()
	h.emit(sessions.Event{Kind: sessions.KindEngagement, Engagement: eng.Name()})
	return nil
}

// Deactivate returns the harness to safe mode (§7.3): it appends the
// engagement notes to STYX.md, tears down the scope summary and the container
// egress allowlist, and rebuilds the safe-mode engine. It is a no-op when no
// engagement is active.
func (h *Harness) Deactivate() error {
	h.mu.Lock()
	eng := h.Engagement
	h.Engagement = nil
	h.mu.Unlock()
	if eng == nil {
		return nil
	}

	// The gate transition cancels every live run before the mode teardown: a
	// run must not spend its remaining turns discovering denial after denial
	// while its frame still describes an engagement that no longer exists
	// (§6.3). The cancellation is a session event, not an audit record.
	h.cancelSubagentRuns("engagement deactivated")

	var errs []error
	if err := h.writeEngagementNotes(eng); err != nil {
		errs = append(errs, err)
	}
	if err := h.configure(); err != nil {
		errs = append(errs, err)
	}
	h.emit(sessions.Event{Kind: sessions.KindEngagement, Detail: "safe mode: engagement " + eng.Name() + " torn down"})
	return errors.Join(errs...)
}

// cancelSubagentRuns cancels every live subagent run on a gate transition
// (docs/specialist-subagents.md §6.3). The runner the session was configured
// with holds them; a rebuild during the transition replaces it afterwards.
func (h *Harness) cancelSubagentRuns(reason string) {
	h.mu.Lock()
	runner := h.subagents
	h.mu.Unlock()
	if runner != nil {
		runner.CancelAll(reason)
	}
}

// writeEngagementNotes appends the engagement's structured notes to STYX.md
// once, at engagement end (§7.5, §10.2). The block is assembled from the
// engagement file and the session's own records; the model never authors it.
func (h *Harness) writeEngagementNotes(eng *engagement.Engagement) error {
	h.mu.Lock()
	if h.notesWritten {
		h.mu.Unlock()
		return nil
	}
	h.notesWritten = true
	started := h.engagementStart
	sessionID := ""
	if h.session != nil {
		sessionID = h.session.ID()
	}
	state := h.state
	h.mu.Unlock()

	tools, artifacts := h.sessionSummary(sessionID)
	notes := memory.EngagementNotes{
		Name:                 eng.Name(),
		Operator:             eng.Operator(),
		Targets:              eng.Targets(),
		ExploitAllowed:       eng.ROE().ExploitAllowed,
		DestructiveForbidden: eng.ROE().DestructiveForbidden,
		Ended:                h.now().UTC().Format(time.RFC3339),
		Tools:                tools,
		Artifacts:            artifacts,
		Findings:             stateFindings(state),
	}
	if expires, ok := eng.Expires(); ok {
		notes.Expires = expires.UTC().Format(time.RFC3339)
	}
	if !started.IsZero() {
		notes.Started = started.UTC().Format(time.RFC3339)
	}

	_, err := memory.AppendEngagementNotes(h.WorkDir, notes)
	if err != nil {
		// A notes write failed: let a later attempt retry rather than losing
		// the record of the engagement.
		h.mu.Lock()
		h.notesWritten = false
		h.mu.Unlock()
		return err
	}
	return nil
}

// stateFindings renders the store's findings as the notes block's one-liners
// (§10.2; docs/engagement-state.md §9). The store — not model recollection — is
// the source of what an engagement found, and a deactivated finding stays in
// the record, marked, rather than vanishing from the notes.
func stateFindings(store *engagementstate.Store) []string {
	if store == nil {
		return nil
	}
	snapshot := store.Snapshot()
	if len(snapshot.Findings) == 0 {
		return nil
	}
	out := make([]string, 0, len(snapshot.Findings))
	for _, f := range snapshot.Findings {
		line := fmt.Sprintf("%s · %s (%s, %s)", f.Severity, f.Title, f.Status, f.Verification)
		if !f.Active {
			line += " [inactive]"
		}
		out = append(out, line)
	}
	return out
}

// sessionSummary folds the session's events into the notes' tool counts and
// artifact list.
func (h *Harness) sessionSummary(sessionID string) (map[string]int, []string) {
	tools := map[string]int{}
	artifacts := map[string]bool{}
	if strings.TrimSpace(sessionID) == "" {
		return tools, nil
	}
	events, err := h.sessions.Replay(h.WorkDir, sessionID)
	if err != nil {
		return tools, nil
	}
	for _, ev := range events {
		switch ev.Kind {
		case sessions.KindToolCall:
			if ev.Tool != "" {
				tools[ev.Tool]++
			}
		case sessions.KindDiff:
			if ev.Path != "" {
				artifacts[ev.Path] = true
			}
		}
	}
	out := make([]string, 0, len(artifacts))
	for path := range artifacts {
		out = append(out, path)
	}
	sort.Strings(out)
	return tools, out
}

// engagementFilePatterns is the gate's engagement-file discovery set, relative
// to the project root. The /engagement picker and `styx report` share it, so a
// file one can see is a file the other can report over.
var engagementFilePatterns = []string{
	"*.engagement.yaml", "*.engagement.yml",
	"engagement.yaml", "engagement.yml",
	filepath.Join(".styx", "*.yaml"), filepath.Join(".styx", "*.yml"),
}

// discoverEngagementFiles returns the engagement files under a project
// directory, deduplicated and sorted.
func discoverEngagementFiles(projectDir string) []string {
	seen := map[string]bool{}
	for _, pattern := range engagementFilePatterns {
		matches, err := filepath.Glob(filepath.Join(projectDir, pattern))
		if err != nil {
			continue
		}
		for _, m := range matches {
			seen[m] = true
		}
	}
	out := make([]string, 0, len(seen))
	for path := range seen {
		out = append(out, path)
	}
	sort.Strings(out)
	return out
}

// ListEngagementFiles returns the engagement files discovered under the
// project directory for the /engagement picker, sorted.
func (h *Harness) ListEngagementFiles() []string {
	return discoverEngagementFiles(h.WorkDir)
}

// modelClient returns the session's model client plus its deferred-provider
// reporter. An injected client (tests) is returned as-is with no reporter.
// Otherwise the provider is resolved lazily on the first turn (§1 "fail on
// demand"): the API key and the GET /models served-model check are deferred,
// so a missing key or an unreachable provider no longer refuses to start. The
// reporter carries the degraded marker into the status bar.
func modelClient(cfg *config.Config, opts Options, env func(string) string) (model.ModelClient, *providerPool) {
	if opts.Client != nil {
		return opts.Client, nil
	}
	pool := newProviderPool(cfg, opts, env)
	return pool, pool
}

// allowedEgress is the container egress allowlist (§5.2): the engagement's
// pinned scope plus any operator-configured extra destinations (model
// endpoint, package mirrors).
func allowedEgress(eng *engagement.Engagement, cfg *config.Config) []netip.Prefix {
	var out []netip.Prefix
	if eng != nil {
		for _, ip := range eng.Scope().Pins() {
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
		out = append(out, eng.Scope().Prefixes()...)
	}
	for _, entry := range cfg.Container.EgressAllow {
		s := strings.TrimSpace(entry)
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out
}

// apiSpecAudit records the target-set row an api_spec_load decides
// (docs/api-spec-targets.md §8): the document, the usable and refused server
// counts, and every resolved address, because a load is where a target set is
// chosen. The loop's own row records the call and its verdict before dispatch;
// this row records what the declaration decided, and the loader writes it
// before any host lands, so an unlogged decision writes nothing.
func (h *Harness) apiSpecAudit(out apispec.Outcome) error {
	if h.audit == nil {
		return nil
	}
	h.mu.Lock()
	mode := audit.ModeSafe
	if h.Mode == policy.ModeEngagement {
		mode = audit.ModeEngagement
	}
	h.mu.Unlock()
	addresses := out.Addresses
	if addresses == nil {
		addresses = []string{}
	}
	return h.audit.Append(audit.Record{
		Mode: mode,
		Tool: apispec.ToolName,
		Params: map[string]any{
			"document":  out.Document,
			"usable":    out.Usable,
			"refused":   out.Refused,
			"addresses": addresses,
		},
		Verdict:  audit.VerdictAllow,
		Reason:   "declared-servers",
		Subagent: out.Subagent,
	})
}

// declaredPins returns the sink api_spec_load pins a usable declared server's
// addresses through (docs/api-spec-targets.md §3.1). A session with no
// container has no resolver to program, so the sink is nil and the load writes
// state only.
func declaredPins(container *containerlayer.Manager) func(string, []netip.Addr) {
	if container == nil {
		return nil
	}
	return func(host string, addrs []netip.Addr) {
		container.AddPins([]containerlayer.NamePin{{Name: host, Addrs: addrs}})
	}
}

// namePins maps the engagement's authorized names onto the container layer's
// resolver pins (§5.2): the harness answers exactly these names and nothing
// else.
func namePins(eng *engagement.Engagement) []containerlayer.NamePin {
	if eng == nil {
		return nil
	}
	hosts := eng.Scope().HostPins()
	out := make([]containerlayer.NamePin, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, containerlayer.NamePin{Name: h.Name, Wildcard: h.Wildcard, Addrs: h.Addrs})
	}
	return out
}

// isolation is the container enforcement level for the status bar and the
// audit trail. An unstarted or unavailable container reports "" so nothing
// claims enforced egress it does not have.
func (h *Harness) isolation() audit.Isolation {
	h.mu.Lock()
	container := h.container
	h.mu.Unlock()
	if container == nil {
		return ""
	}
	switch container.Isolation() {
	case containerlayer.IsolationContainer, containerlayer.IsolationDegraded:
		return audit.Isolation(container.Isolation())
	default:
		return ""
	}
}

// modeAndEngagement reads the current mode and engagement together, under the
// lock a concurrent mode switch also takes.
func (h *Harness) modeAndEngagement() (policy.Mode, *engagement.Engagement) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Mode, h.Engagement
}

// emitIsolation surfaces the session's isolation level once, three ways
// (§5.2, §9.5): the status bar reads it, the stream renders this banner, and
// the audit trail records the level on every subsequent call.
func (h *Harness) emitIsolation(info containerlayer.SessionInfo) {
	detail := "container isolation: egress enforced at the host edge"
	if info.Degraded {
		detail = "degraded isolation: the host firewall could not be programmed; the session container has no external network and egress is limited to pinned scope through the harness proxy"
	}
	h.emit(sessions.Event{Kind: sessions.KindIsolation, Detail: detail, Isolation: string(info.Isolation)})
}

// engagementContext renders the §7.4 advisory scope summary, or nil in safe
// mode. changed is the diff's changed operations on the narrowed hosts: run
// context, set before the first turn, authorizing nothing (§5.3).
func engagementContext(eng *engagement.Engagement, changed []string) *agent.EngagementContext {
	if eng == nil {
		return nil
	}
	ctx := &agent.EngagementContext{
		Name:                 eng.Name(),
		Targets:              eng.Targets(),
		ExploitAllowed:       eng.ROE().ExploitAllowed,
		ExploitAuto:          eng.ROE().AutonomyLevel() == policy.AutonomyAuto,
		DestructiveForbidden: eng.ROE().DestructiveForbidden,
		OSINTAllowed:         eng.ROE().OSINTAllowed,
		Changed:              changed,
	}
	if w := eng.ROE().TimeWindow; w != nil {
		tz := w.TZ
		if tz == "" {
			tz = "UTC"
		}
		ctx.TimeWindow = fmt.Sprintf("%s–%s %s", w.Start, w.End, tz)
	}
	if expires, ok := eng.Expires(); ok {
		ctx.Expires = expires.UTC().Format(time.RFC3339)
	}
	return ctx
}

// Submit runs one loop turn for a user input and replaces the session
// conversation with the run's result: the loop returns the full post-run
// conversation, already compacted if it crossed the threshold (§4.5).
func (h *Harness) Submit(ctx context.Context, text string) error {
	_, err := h.SubmitResult(ctx, text)
	return err
}

// SubmitResult is Submit with the loop's own accounting returned alongside the
// error. The headless runner needs the run's turns and answer text, which the
// interactive caller never reads (docs/headless-ci.md §6.3).
func (h *Harness) SubmitResult(ctx context.Context, text string) (agent.Result, error) {
	h.mu.Lock()
	history := append([]model.Message(nil), h.messages...)
	// Capture the loop so a concurrent /mode switch cannot swap it mid-turn.
	loop := h.Loop
	h.mu.Unlock()

	result, err := loop.Run(ctx, history, text)

	// The loop returns the full post-run conversation (post-compaction, §4.5):
	// replace rather than append so a compaction is never undone by the next
	// turn replaying the old history.
	h.mu.Lock()
	h.messages = append([]model.Message(nil), result.Messages...)
	h.mu.Unlock()
	return result, err
}

// Compact runs the manual /compact override (§4.5): it compacts the session
// conversation now, ignoring the threshold, and honors an optional custom
// instruction. The resulting conversation replaces the session's context and
// the compaction is emitted as a session event.
func (h *Harness) Compact(ctx context.Context, instruction string) (string, error) {
	h.mu.Lock()
	compactor := h.compactor
	conversation := append([]model.Message(nil), h.messages...)
	h.mu.Unlock()

	if compactor == nil {
		return "", errors.New("compaction is not configured")
	}
	if len(conversation) == 0 {
		return "nothing to compact yet", nil
	}

	out, result, err := compactor.Compact(ctx, conversation, instruction)
	if err != nil {
		return "", err
	}
	if result == nil {
		return "nothing to compact (the recent turns are kept verbatim)", nil
	}

	h.mu.Lock()
	h.messages = out
	h.mu.Unlock()
	h.emit(sessions.Event{Kind: sessions.KindCompaction, Detail: result.Detail})
	return result.Detail, nil
}

// CompactionLevel is the current context-window fill fraction, with whether
// the model's context window is known. It feeds the status bar (§9.1).
func (h *Harness) CompactionLevel() (float64, bool) {
	h.mu.Lock()
	compactor := h.compactor
	messages := append([]model.Message(nil), h.messages...)
	h.mu.Unlock()
	if compactor == nil || compactor.Settings().ContextWindow <= 0 {
		return 0, false
	}
	return compactor.Level(messages), true
}

// ClearConversation drops the session's conversation context (§9.4 /clear).
// The system prompt, engagement context, and audit trail are untouched:
// /clear forgets the chat, never an authorization boundary (§4.5).
func (h *Harness) ClearConversation() {
	h.mu.Lock()
	h.messages = nil
	h.mu.Unlock()
}

// CheckForUpdate makes the notifier's single releases-latest fetch and, when a
// newer release exists, emits a KindUpdate event with the upgrade hint. It is a
// no-op when the notifier is disabled, and it re-checks the mode so it never
// phones home while engagement mode is active (§12.3). It is called once at
// session start.
func (h *Harness) CheckForUpdate(ctx context.Context) {
	h.mu.Lock()
	notifier, mode, version := h.notifier, h.Mode, h.Version
	if notifier == nil || mode == policy.ModeEngagement || h.updateNotified {
		h.mu.Unlock()
		return
	}
	h.updateNotified = true
	h.mu.Unlock()

	rel, newer, err := notifier.Check(ctx)
	if err != nil || !newer {
		return
	}
	detail := fmt.Sprintf("styx %s is available (you have %s)", rel.Version, version)
	if rel.URL != "" {
		detail += ": " + rel.URL
	}
	h.emit(sessions.Event{Kind: sessions.KindUpdate, Detail: detail})
}

// memoryText is the /memory rendering: the project's STYX.md as auto-loaded
// into the system prompt, or where the harness looked (§10.2, §9.4).
func (h *Harness) memoryText() string {
	path := memory.Path(h.WorkDir)
	if strings.TrimSpace(h.memory) == "" {
		return fmt.Sprintf("no project memory: %s is absent (create it to auto-load notes into the system prompt)", path)
	}
	return "project memory (" + path + "):\n\n" + strings.TrimRight(h.memory, "\n")
}

// Messages returns a copy of the session conversation.
func (h *Harness) Messages() []model.Message {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]model.Message(nil), h.messages...)
}

// SessionID is the current session's identifier.
func (h *Harness) SessionID() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.session == nil {
		return ""
	}
	return h.session.ID()
}

// Close releases the session log and the audit trail. An engagement still
// active at close ends here: its notes are appended to STYX.md before the
// session log is released (§7.5, §10.2).
func (h *Harness) Close() error {
	h.mu.Lock()
	eng := h.Engagement
	h.Engagement = nil
	h.mu.Unlock()

	var errs []error
	if eng != nil {
		errs = append(errs, h.writeEngagementNotes(eng))
	}

	h.mu.Lock()
	session := h.session
	h.session = nil
	container := h.container
	h.container = nil
	browserDriver := h.browserDriver
	h.browserDriver = nil
	mcp := h.mcp
	h.mcp = nil
	state := h.state
	h.state = nil
	h.pendingParses = nil
	h.mu.Unlock()

	if session != nil {
		errs = append(errs, session.Close())
	}
	if state != nil {
		errs = append(errs, state.Close())
	}
	if mcp != nil {
		errs = append(errs, mcp.Close())
	}
	if browserDriver != nil {
		errs = append(errs, browserDriver.Close())
	}
	if container != nil {
		errs = append(errs, container.Close())
	}
	if h.audit != nil {
		errs = append(errs, h.audit.Close())
	}
	return errors.Join(errs...)
}

// MCPServers returns the configured servers' lifecycle states, for the status
// bar and /status (§5.5, §9.1).
func (h *Harness) MCPServers() []mcpclient.ServerStatus {
	h.mu.Lock()
	mcp := h.mcp
	h.mu.Unlock()
	if mcp == nil {
		return nil
	}
	return mcp.Statuses()
}

// errWriter is the harness's stderr, defaulting to the process's when a caller
// wired none. Harness-owned messages belong on it: headless, stdout is the
// answer alone (docs/headless-ci.md §6.1).
func (h *Harness) errWriter() io.Writer {
	if h.errOut != nil {
		return h.errOut
	}
	return os.Stderr
}

// setUI installs the live event sink (the TUI). Events are still persisted
// whether or not a UI is attached. MCP lifecycle events held before a sink
// existed (see backlog) are delivered to it first, so the start of the session
// is visible in the stream and not only in the session log.
func (h *Harness) setUI(ui func(sessions.Event)) {
	if ui == nil {
		h.mu.Lock()
		h.ui, h.backlog = nil, nil
		h.mu.Unlock()
		return
	}
	// h.ui stays nil until the hold is empty, so the sink goes live only after
	// every held event has reached it. A server that becomes ready while the
	// earlier lines are still being delivered therefore joins the hold and keeps
	// its place after them, instead of overtaking them or arriving twice.
	for {
		h.mu.Lock()
		batch := h.backlog
		h.backlog = nil
		if len(batch) == 0 {
			h.ui, h.uiAttached = ui, true
			h.mu.Unlock()
			return
		}
		h.mu.Unlock()
		for _, ev := range batch {
			ui(ev)
		}
	}
}

// setPromptUI installs the live operator-interaction sink (the TUI's inline
// cards).
func (h *Harness) setPromptUI(ask func(tui.PromptMsg)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ask = ask
}

// setSubmitter installs the live session's turn submitter, so a slash command
// can start a turn without blocking the UI goroutine.
func (h *Harness) setSubmitter(submit func(string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.submitter = submit
}

// askOperator delivers one card to the TUI and waits for the operator's
// choice. An empty choice means no interactive operator is attached; callers
// then take their safe default. The wait is bounded by ctx.
func (h *Harness) askOperator(ctx context.Context, p tui.Prompt) (string, error) {
	h.mu.Lock()
	ask := h.ask
	h.mu.Unlock()
	if ask == nil {
		return "", nil
	}
	reply := make(chan string, 1)
	ask(tui.PromptMsg{Prompt: p, Reply: func(choice string) {
		select {
		case reply <- choice:
		default:
		}
	}})
	select {
	case choice := <-reply:
		return choice, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// operator adapts the harness's live TUI interaction onto the agent's
// prompter, diff-reviewer, and plan-approver interfaces. It is a distinct type
// because the Harness already has a Prompt field (the system prompt).
type operator struct{ h *Harness }

// Prompt implements agent.Prompter (§6.4, §9.3): it renders an inline
// permission card and maps the operator's choice onto a loop decision.
func (o operator) Prompt(ctx context.Context, req agent.PromptRequest) (agent.Decision, error) {
	choice, err := o.h.askOperator(ctx, tui.Prompt{
		Kind:     tui.PromptPermission,
		Tool:     req.Tool,
		Params:   req.Params,
		Reason:   string(req.Reason),
		Risk:     riskClass(req.Tool),
		Subagent: req.Subagent,
	})
	if err != nil {
		return agent.DecisionDeny, err
	}
	switch choice {
	case tui.ChoiceAllowOnce:
		return agent.DecisionAllowOnce, nil
	case tui.ChoiceAllowSession:
		return agent.DecisionAllowSession, nil
	default:
		return agent.DecisionDeny, nil
	}
}

// Review implements agent.DiffReviewer (§9.2): it renders a staged write's
// diff and maps the operator's choice onto a review decision.
func (o operator) Review(ctx context.Context, req agent.DiffRequest) (agent.DiffDecision, error) {
	choice, err := o.h.askOperator(ctx, tui.Prompt{
		Kind:     tui.PromptDiff,
		Tool:     req.Tool,
		Params:   req.Params,
		Path:     req.Diff.Path,
		Diff:     req.Diff,
		Subagent: req.Subagent,
	})
	if err != nil {
		return agent.DiffReject, err
	}
	switch choice {
	case tui.ChoiceAccept:
		return agent.DiffAccept, nil
	case tui.ChoiceAcceptRest:
		return agent.DiffAcceptRest, nil
	default:
		return agent.DiffReject, nil
	}
}

// Approve implements agent.PlanApprover (§9.2): it renders a plan-approval
// card and reports whether the operator pre-authorized the turn.
func (o operator) Approve(ctx context.Context, plan agent.Plan) (bool, error) {
	steps := make([]sessions.PlanStep, 0, len(plan.Actions))
	for _, a := range plan.Actions {
		steps = append(steps, sessions.PlanStep{Tool: a.Tool, Params: a.Params})
	}
	choice, err := o.h.askOperator(ctx, tui.Prompt{
		Kind:  tui.PromptPlan,
		Steps: steps,
	})
	if err != nil {
		return false, err
	}
	return choice == tui.ChoiceApprove, nil
}

// riskClass names a tool's risk class for the permission card (§9.3).
func riskClass(tool string) string {
	switch tool {
	case "read_file", "glob", "grep":
		return "read"
	case "write_file", "edit_file":
		return "write"
	case "bash", "code_exec":
		return "exec"
	case "web_fetch", "ssh_logs":
		return "network"
	case "dispatch_subagent":
		return "delegation"
	case agent.PlanToolName:
		return "plan"
	default:
		return ""
	}
}

// preUIAttachDepth bounds the MCP events held for a front end that attaches
// after Build. Session start connects a handful of servers; the room only stops
// an unbounded hold if a front end never attaches.
const preUIAttachDepth = 64

// emit is the loop's session event bus: persist, then render (§4.3).
func (h *Harness) emit(ev sessions.Event) {
	if ev.Kind == sessions.KindUsage {
		h.recordUsage(ev)
	}

	h.mu.Lock()
	// Keep the per-role run seeds current as runs start, so a mode switch that
	// rebuilds the runner never seeds it below a run this process already
	// minted (docs/child-runs.md §2.3).
	if ev.Kind == sessions.KindSubagent && ev.Detail == subagent.DetailStart {
		for role, n := range subagent.SeedsFromEvents([]sessions.Event{ev}) {
			if n > h.runSeeds[role] {
				if h.runSeeds == nil {
					h.runSeeds = map[string]uint64{}
				}
				h.runSeeds[role] = n
			}
		}
	}
	session, ui := h.session, h.ui
	if ui == nil && !h.uiAttached && ev.Kind == sessions.KindMCP && len(h.backlog) < preUIAttachDepth {
		h.backlog = append(h.backlog, ev)
	}
	h.mu.Unlock()

	if session != nil {
		if err := session.Record(ev); err != nil && !h.warned {
			h.warned = true
			_, _ = fmt.Fprintf(h.errWriter(), "styx: session log is not recording: %v\n", err)
		}
	}
	if ui != nil {
		ui(ev)
	}
}

// recordUsage folds one turn's token accounting into the session totals and
// prices it at the moment it arrived (§3.1). Cost is computed per event, so a
// turn that straddles a peak/off-peak boundary is billed correctly.
func (h *Harness) recordUsage(ev sessions.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.usage.PromptTokens += ev.PromptTokens
	h.usage.CompletionTokens += ev.CompletionTokens
	h.usage.TotalTokens += ev.PromptTokens + ev.CompletionTokens
	h.usage.CacheHitTokens += ev.CacheHitTokens
	h.usage.CacheMissTokens += ev.CacheMissTokens
	// Price with the model that produced the turn, stamped at request time:
	// a /model swap while the turn was in flight must not reprice it.
	id := ev.Model
	if id == "" {
		id = h.model
	}
	m, ok := h.Config.ModelByID(id)
	if !ok || !m.Priced() {
		// No configured rate: the cost readout says cost — rather than
		// claiming the turns were free (§3.4).
		h.unpriced = true
		return
	}
	info, ok := h.Config.ModelInfoByID(id)
	if !ok {
		h.unpriced = true
		return
	}
	h.cost += info.Pricing.Cost(model.Usage{
		PromptTokens:     ev.PromptTokens,
		CompletionTokens: ev.CompletionTokens,
		CacheHitTokens:   ev.CacheHitTokens,
		CacheMissTokens:  ev.CacheMissTokens,
	}, h.now())
}

// Usage returns the session's accumulated token accounting.
func (h *Harness) Usage() model.Usage {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.usage
}

// Cost returns the session's accumulated model spend in US dollars.
func (h *Harness) Cost() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cost
}

// costText is the status bar's spend readout (§3.1, §9.1). It is empty until a
// turn reports usage.
func (h *Harness) costText() string {
	h.mu.Lock()
	usage, cost, unpriced := h.usage, h.cost, h.unpriced
	h.mu.Unlock()
	if usage.TotalTokens == 0 {
		return ""
	}
	if unpriced {
		return "cost —"
	}
	return fmt.Sprintf("cost $%.4f", cost)
}

// usageText is the /status spend line, with the cache-token split that drives
// the pricing (§3.1).
func (h *Harness) usageText() string {
	h.mu.Lock()
	usage, cost, unpriced := h.usage, h.cost, h.unpriced
	h.mu.Unlock()
	if usage.TotalTokens == 0 {
		return "cost:     no model usage recorded yet"
	}
	if unpriced {
		return fmt.Sprintf("cost:     — (%d prompt, %d completion; cache %d hit / %d miss)",
			usage.PromptTokens, usage.CompletionTokens, usage.CacheHitTokens, usage.CacheMissTokens)
	}
	return fmt.Sprintf("cost:     $%.4f (%d prompt, %d completion; cache %d hit / %d miss)",
		cost, usage.PromptTokens, usage.CompletionTokens, usage.CacheHitTokens, usage.CacheMissTokens)
}

// printDegradedCapabilities emits one `styx: ` line per provider that cannot
// enforce strict tool schemas, after the identity line and before the first
// turn (docs/providers-and-routing.md §6).
func (h *Harness) printDegradedCapabilities(w io.Writer) {
	if h.provider == nil {
		return
	}
	for _, p := range h.provider.degradedStrictProviders() {
		_, _ = fmt.Fprintf(w, "styx: provider %s: no strict tool schemas — arguments validated by the repair layer only\n", p.Name)
	}
}

// packDetection is the harness-decided pack evidence for the current prefix
// (§8.2): engagement active, an RE-class MCP server connected, or log/IR
// artifacts present. It is evaluated once per configure and cached on the
// selection; it is never consulted per call.
func (h *Harness) packDetection(mode policy.Mode) skillpacks.Detection {
	d := skillpacks.Detection{EngagementActive: mode == policy.ModeEngagement}
	for _, s := range h.MCPServers() {
		if s.Status == mcpclient.StatusReady && skillpacks.IsREMCPName(s.Name) {
			d.REMCPConnected = true
			break
		}
	}
	d.LogArtifactsOpen = hasLogArtifacts(h.WorkDir)
	return d
}

// packSelection returns the cached pack selection, fixed at the last configure.
func (h *Harness) packSelection() skillpacks.Selection {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.packs
}

// packStatus is the status bar's active-pack readout (§9.1): the packs whose
// full workflow is injected, joined for a one-line display.
func (h *Harness) packStatus() string {
	return strings.Join(h.packSelection().ActiveNames(), "+")
}

// packText is the /pack rendering: every pack's resolved state, its reason, its
// presets, and (for an active domain) its recommended MCP servers.
func (h *Harness) packText() string {
	sel := h.packSelection()
	var b strings.Builder
	b.WriteString("skill packs (harness-selected; the model never chooses):")
	for _, st := range sel.States() {
		state := "compact"
		if st.Full {
			state = "full"
		}
		fmt.Fprintf(&b, "\n  %-9s %-7s %s", st.Pack.ID, state, st.Reason)
		if len(st.Pack.Presets) > 0 {
			b.WriteString("  presets: " + strings.Join(st.Pack.Presets, ", "))
		}
		if len(st.Pack.Delta.Add) > 0 {
			b.WriteString("  tools: " + strings.Join(st.Pack.Delta.Add, ", "))
		}
	}
	var recs []string
	for _, st := range sel.States() {
		if !st.Full {
			continue
		}
		for _, rec := range st.Pack.MCP {
			line := fmt.Sprintf("\n  [%s] %s → %s", st.Pack.ID, rec.Capability, rec.Recommended)
			if len(rec.Alternative) > 0 {
				line += " (alternatives: " + strings.Join(rec.Alternative, ", ") + ")"
			}
			recs = append(recs, line)
		}
	}
	if len(recs) > 0 {
		b.WriteString("\n\nrecommended MCP servers (styx ships none):")
		b.WriteString(strings.Join(recs, ""))
	}
	return b.String()
}

// applyPackTags applies the active packs' allowlist deltas to the session's
// tools (§8.1): a tool a delta classifies carries the tag into the policy
// engine and the audit record. Only the registry sets these tags.
func applyPackTags(tools []agent.Tool, sel skillpacks.Selection) {
	for i := range tools {
		exploit, destructive := sel.Tags(tools[i].Name)
		if exploit {
			tools[i].ExploitClass = true
		}
		if destructive {
			tools[i].Destructive = true
		}
	}
}

// packScanMaxDepth bounds the session-start artifact scan so a large repository
// is never walked in full.
const packScanMaxDepth = 3

// packScanSkipDirs are directories the artifact scan does not descend into:
// dependency and build trees, and anything hidden.
var packScanSkipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "target": true,
	"dist": true, "build": true, ".git": true,
}

// hasLogArtifacts reports whether the project holds a log or IR artifact
// (§8.2: "log/IR artifacts opened → blue team"). The scan is bounded and
// conservative: only well-known forensic/log extensions under a shallow tree
// activate the domain.
func hasLogArtifacts(root string) bool {
	found := false
	//nolint:errcheck // a best-effort detection scan: an unreadable subtree is skipped.
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if found {
			return fs.SkipDir
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return nil
		}
		depth := 0
		if rel != "." {
			depth = strings.Count(filepath.ToSlash(rel), "/") + 1
		}
		if d.IsDir() {
			name := d.Name()
			if p != root && (strings.HasPrefix(name, ".") || packScanSkipDirs[name]) {
				return fs.SkipDir
			}
			if depth >= packScanMaxDepth {
				return fs.SkipDir
			}
			return nil
		}
		if skillpacks.LooksLikeLogArtifact(d.Name()) {
			found = true
		}
		return nil
	})
	return found
}

// providerText is the status bar's degraded-provider readout: empty when the
// provider is healthy, untried, or an injected test client.
func (h *Harness) providerText() string {
	if h.provider == nil {
		return ""
	}
	return h.provider.ProviderStatus()
}

// Status is the status-bar state for the TUI (§9.1).
func (h *Harness) Status(busy bool) tui.Status {
	mode, eng := h.modeAndEngagement()
	return tui.Status{
		Mode:       string(mode),
		Packs:      h.packStatus(),
		Model:      h.currentModel(),
		Provider:   h.providerText(),
		Targets:    scopeText(eng),
		Autonomy:   autonomyText(eng),
		Pending:    h.pendingParseText(),
		Session:    shortID(h.SessionID()),
		Isolation:  string(h.isolation()),
		Browser:    h.browserText(),
		MCP:        mcpStatusText(h.MCPServers()),
		Compaction: h.compactionText(),
		Cost:       h.costText(),
		Runs:       h.runsText(),
		Busy:       busy,
	}
}

// runsText is the status bar's live run counter (docs/specialist-subagents.md
// §5.3): how many subagent runs are executing against the concurrency cap, and
// how many wait behind it. It is empty when no run is live, so an idle bar says
// nothing about delegation.
func (h *Harness) runsText() string {
	h.mu.Lock()
	runner := h.subagents
	h.mu.Unlock()
	if runner == nil {
		return ""
	}
	running, queued, capacity := runner.Concurrency()
	if running == 0 && queued == 0 {
		return ""
	}
	text := fmt.Sprintf("runs %d/%d", running, capacity)
	if queued > 0 {
		text += fmt.Sprintf(" (%d queued)", queued)
	}
	return text
}

// pendingParseText is the status bar's pending-parse readout
// (docs/parser-tool-contracts.md §4): how many scanner artifacts are waiting for
// their parser. It is empty in safe mode and when nothing is pending. The count
// is read, not reconciled: the exec observer and the digest keep the obligation
// set current, so the bar stays cheap enough to render every frame.
func (h *Harness) pendingParseText() string {
	h.mu.Lock()
	tracker := h.pendingParses
	h.mu.Unlock()
	if tracker == nil {
		return ""
	}
	count := tracker.Count()
	if count == 0 {
		return ""
	}
	return fmt.Sprintf("parse %d pending", count)
}

// autonomyText is the status bar's exploitation-autonomy marker
// (docs/exploitation-phase.md §7): it reads "exploit auto" while the level is
// auto, and nothing at prompt — the prompt card is already its own signal.
func autonomyText(eng *engagement.Engagement) string {
	if eng == nil || eng.ROE().AutonomyLevel() != policy.AutonomyAuto {
		return ""
	}
	return "exploit auto"
}

// scopeText is the status bar's in-scope target readout when an engagement is
// active (§9.1). It lists the first few targets and summarizes the rest so the
// one-line bar never floods.
func scopeText(eng *engagement.Engagement) string {
	if eng == nil {
		return ""
	}
	targets := eng.Targets()
	if len(targets) == 0 {
		return ""
	}
	const maxShown = 3
	shown := targets
	suffix := ""
	if len(shown) > maxShown {
		shown = shown[:maxShown]
		suffix = fmt.Sprintf(" +%d", len(targets)-maxShown)
	}
	return "scope " + strings.Join(shown, ",") + suffix
}

// compactionText is the status bar's context-fill readout (§4.5, §9.1).
func (h *Harness) compactionText() string {
	level, ok := h.CompactionLevel()
	if !ok {
		return ""
	}
	return fmt.Sprintf("ctx %.0f%%", level*100)
}

// mcpStatusText summarizes MCP server connectivity for the status bar (§5.5,
// §9.1): "mcp 2/2" when all are ready, "mcp 1/2" when one failed. It is empty
// when the project configures no servers.
func mcpStatusText(statuses []mcpclient.ServerStatus) string {
	if len(statuses) == 0 {
		return ""
	}
	ready := 0
	for _, s := range statuses {
		if s.Status == mcpclient.StatusReady {
			ready++
		}
	}
	return fmt.Sprintf("mcp %d/%d", ready, len(statuses))
}

// shortID trims a session ID for the one-line status bar.
func shortID(id string) string {
	if len(id) <= 24 {
		return id
	}
	return id[:24]
}

// ListSessions returns the project's past sessions, newest first.
func (h *Harness) ListSessions() ([]sessions.Summary, error) {
	return h.sessions.List(h.WorkDir)
}

// Resume restores a past session's conversation into this process (§10.1).
// The argument may be a full session ID or an unambiguous prefix.
func (h *Harness) Resume(id string) (sessions.Summary, error) {
	summaries, err := h.sessions.List(h.WorkDir)
	if err != nil {
		return sessions.Summary{}, err
	}
	var match *sessions.Summary
	for i := range summaries {
		if summaries[i].ID == id {
			match = &summaries[i]
			break
		}
		if strings.HasPrefix(summaries[i].ID, id) {
			if match != nil {
				return sessions.Summary{}, fmt.Errorf("session %q matches more than one session", id)
			}
			match = &summaries[i]
		}
	}
	if match == nil {
		return sessions.Summary{}, fmt.Errorf("no session matches %q", id)
	}

	events, err := h.sessions.Replay(h.WorkDir, match.ID)
	if err != nil {
		return sessions.Summary{}, err
	}
	conversation := agent.Conversation(events)
	seeds := subagent.SeedsFromEvents(events)
	resumed, err := h.sessions.Resume(h.WorkDir, match.ID)
	if err != nil {
		return sessions.Summary{}, err
	}

	h.mu.Lock()
	previous := h.session
	h.session = resumed
	h.messages = conversation
	runner := h.subagents
	h.runSeeds = seeds
	h.mu.Unlock()
	if runner != nil {
		runner.Seed(seeds)
	}
	if previous != nil {
		_ = previous.Close()
	}
	return *match, nil
}

// statusText is the /status rendering.
func (h *Harness) statusText() string {
	mode, eng := h.modeAndEngagement()
	current := h.currentModel()
	modelLine := current
	if m, ok := h.Config.ModelByID(current); ok {
		modelLine = fmt.Sprintf("%s (%s)", current, m.EffectiveProvider())
	}
	lines := []string{
		fmt.Sprintf("mode:     %s", mode),
		fmt.Sprintf("packs:    %s", h.packStatus()),
		fmt.Sprintf("model:    %s", modelLine),
		fmt.Sprintf("session:  %s", h.SessionID()),
		fmt.Sprintf("project:  %s", h.WorkDir),
	}
	if eng != nil {
		lines = append(lines, fmt.Sprintf("engagement: %s", eng.Name()))
		lines = append(lines, fmt.Sprintf("targets:  %s", strings.Join(eng.Targets(), ", ")))
	}
	if iso := h.isolation(); iso != "" {
		lines = append(lines, fmt.Sprintf("isolation: %s", iso))
	}
	if level, ok := h.CompactionLevel(); ok {
		lines = append(lines, fmt.Sprintf("context:  %.0f%% of the model window", level*100))
	}
	lines = append(lines, h.usageText())
	for _, s := range h.MCPServers() {
		lines = append(lines, fmt.Sprintf("mcp:      %s %s (%s)", s.Name, s.Status, s.Detail))
	}
	lines = append(lines, h.providerLines()...)
	lines = append(lines, h.routingLines(current)...)
	lines = append(lines, fmt.Sprintf("messages: %d", len(h.Messages())))
	return strings.Join(lines, "\n")
}

// providerLines is /status's provider block: each endpoint's host, credential
// presence (set/absent, never a value), capabilities, and billing clock.
func (h *Harness) providerLines() []string {
	var lines []string
	for _, p := range h.Config.Providers {
		host := p.BaseURL
		if u, err := url.Parse(p.BaseURL); err == nil && u.Host != "" {
			host = u.Host
		}
		cred := "absent"
		if p.APIKeyEnv != "" && h.env != nil && strings.TrimSpace(h.env(p.APIKeyEnv)) != "" {
			cred = "set"
		}
		var caps []string
		if p.Capabilities.StrictTools {
			caps = append(caps, "strict_tools")
		}
		if p.Capabilities.Reasoning {
			caps = append(caps, "reasoning")
		}
		capText := "none"
		if len(caps) > 0 {
			capText = strings.Join(caps, ",")
		}
		lines = append(lines, fmt.Sprintf("provider: %s  %s  credential %s  capabilities %s  billing %s",
			p.Name, host, cred, capText, p.Billing))
		if !p.Capabilities.StrictTools {
			lines = append(lines, fmt.Sprintf("provider: %s  no strict tool schemas — arguments validated by the repair layer only", p.Name))
		}
	}
	return lines
}

// routingLines is /status's routing block: one line per role whose model
// differs from the root's, role → model (provider).
func (h *Harness) routingLines(current string) []string {
	roles := make([]string, 0, len(h.Config.Routing))
	for role := range h.Config.Routing {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	var lines []string
	for _, role := range roles {
		id := h.Config.Routing[role]
		if id == "" || id == current {
			continue
		}
		provider := ""
		if m, ok := h.Config.ModelByID(id); ok {
			provider = m.EffectiveProvider()
		}
		if provider != "" {
			lines = append(lines, fmt.Sprintf("route:    %s → %s (%s)", role, id, provider))
		} else {
			lines = append(lines, fmt.Sprintf("route:    %s → %s", role, id))
		}
	}
	return lines
}
