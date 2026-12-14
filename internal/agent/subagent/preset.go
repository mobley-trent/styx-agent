package subagent

import (
	"bytes"
	_ "embed"
	"fmt"
	"sort"
	"strings"
	"text/template"

	"github.com/mobley-trent/styx-agent/internal/agent"
	"github.com/mobley-trent/styx-agent/internal/apispec"
	"github.com/mobley-trent/styx-agent/internal/parsers"
)

// Network classifies a preset's reach (§5.4). A preset that is networkless has
// no network tool in its allowlist and its exec is confined to the session
// container, whose egress already follows the engagement scope.
type Network string

const (
	// NetworkNone is a preset with no network tooling at all.
	NetworkNone Network = "none"
	// NetworkScope is a preset whose network tools are scope-checked against
	// the engagement.
	NetworkScope Network = "scope"
)

// DefaultMaxTurns is every preset's turn bound (§4.1: each subagent run is
// bounded at 40 turns). It is per-run, not configurable per dispatch, so a
// runaway subagent is structurally impossible.
const DefaultMaxTurns = 40

// interceptProxyTools are the capture-reading proxy verbs
// (docs/browser-and-proxy.md §4.6). They are reach tools: each one reads or
// replays traffic the harness captured.
var interceptProxyTools = []string{"proxy_history", "proxy_exchange", "proxy_replay"}

// networkTools are the tools that reach the network directly. A networkless
// preset must not carry any of them. The set is the check that keeps the
// network class derived from the allowlist rather than trusted
// (docs/specialist-subagents.md §2): the browser and proxy families reach
// through the harness, and web_search reaches a provider host the engagement
// does not authorize (docs/web-search-and-osint.md §10), so all of them count.
var networkTools = func() map[string]bool {
	out := map[string]bool{
		"web_fetch":  true,
		"web_search": true,
		"ssh_logs":   true,
	}
	for _, name := range agent.BrowserToolNames() {
		out[name] = true
	}
	for _, name := range interceptProxyTools {
		out[name] = true
	}
	return out
}()

// Preset is one built-in subagent role (§5.4): its system prompt, its tool
// allowlist, its turn bound, and its safety classification.
type Preset struct {
	// Name is the role the model dispatches by ("coder", "recon", ...).
	Name string
	// Description is the one-line role summary shown to the main model.
	Description string
	// Tools is the preset's tool allowlist, exactly as specced. The
	// delegation tool is never part of it; Allowlist enforces that even for a
	// hand-built preset.
	Tools []string
	// MaxTurns is the run's turn bound.
	MaxTurns int
	// Network classifies the preset's reach.
	Network Network
	// EngagementGated marks a preset that refuses to start outside engagement
	// mode (§5.4, §6.1: not just exploit-dev any more).
	EngagementGated bool
	// RequiresExploit marks a preset that presumes a foothold, so its gate
	// also needs roe.exploit_allowed (§6.1). The gate follows what the role
	// presumes, never what a particular call may do: the flag still binds
	// every call an ungated-by-flag role makes.
	RequiresExploit bool

	// section is the role's prompt data, embedded from promptdata.
	section string
}

// SystemPrompt is the preset's byte-stable system prompt: the shared subagent
// framing followed by the role section.
func (p Preset) SystemPrompt() string {
	base := strings.TrimSpace(preamble) + "\n\n" + strings.TrimSpace(p.section)
	return base + "\n"
}

// Allowlist is the preset's tool names, always with the delegation tool
// stripped: a subagent never receives dispatch_subagent, so one nesting level
// is structural rather than a rule the model could ignore (§4.2).
func (p Preset) Allowlist() []string {
	out := make([]string, 0, len(p.Tools))
	for _, name := range p.Tools {
		if name == agent.DispatchSubagentToolName {
			continue
		}
		out = append(out, name)
	}
	return out
}

//go:embed promptdata/base.md
var preamble string

//go:embed promptdata/coder.md
var coderSection string

//go:embed promptdata/recon.md
var reconSection string

//go:embed promptdata/exploit-dev.md
var exploitDevSection string

//go:embed promptdata/log-triage.md
var logTriageSection string

//go:embed promptdata/webapp.md
var webappSection string

//go:embed promptdata/identity.md
var identitySection string

//go:embed promptdata/post-exploit.md
var postExploitSection string

//go:embed promptdata/critic.md
var criticSection string

//go:embed promptdata/frame.md.tmpl
var frameTemplate string

// stateTools are the engagement-state tools every preset except the critic
// receives (§5.4 of the spec, docs/engagement-state.md §7): parsers run inside
// subagents, so the write path must reach them, and provenance already carries
// subagent attribution. The parser tools come with them — every other preset
// receives the six (docs/parser-tool-contracts.md §9), because the subagent
// that runs a scanner is the one that should parse its output — and so does
// the advisory
// attack-path suggestion (docs/attack-paths.md §6): a subagent planning the
// next move reads the same ranking the main loop does — and the ranked
// exploitation plan beside it (docs/exploitation-phase.md §4).
// `api_spec_load` joins them (docs/api-spec-targets.md §8): a subagent told to
// test an API must be able to read the API's own declaration.
var stateTools = append(
	append([]string{"state_query", "state_update", "attack_path_suggest", "exploit_plan_suggest"}, parsers.Names()...),
	apispec.ToolName,
)

// stateReadTools is the read-only slice of stateTools (§2): the record's read
// path and nothing else. No state_update, no parser, no api_spec_load — so the
// critic cannot write even by mis-declaring a tool, because the writing tools
// are absent rather than refused (ADR-0017).
var stateReadTools = []string{"state_query", "attack_path_suggest", "exploit_plan_suggest"}

// presets is the built-in registry, in stable display order (§5.4).
var presets = []Preset{
	{
		Name:        "coder",
		Description: "Implement and modify code in the workspace, then build and test it.",
		Tools:       append([]string{"read_file", "write_file", "edit_file", "glob", "grep", "bash", "code_exec"}, stateTools...),
		MaxTurns:    DefaultMaxTurns,
		Network:     NetworkNone,
		section:     coderSection,
	},
	{
		Name:        "recon",
		Description: "Reconnaissance within the engagement scope: passive collection, then active probes.",
		Tools:       append([]string{"web_fetch", "web_search", "browser_navigate", "browser_read", "browser_click", "browser_type", "browser_screenshot", "browser_download", "bash", "read_file", "glob", "grep"}, stateTools...),
		MaxTurns:    DefaultMaxTurns,
		Network:     NetworkScope,
		section:     reconSection,
	},
	{
		Name:            "exploit-dev",
		Description:     "Develop and validate exploitation against authorized in-scope targets. Engagement-gated, needs exploit_allowed.",
		Tools:           append([]string{"bash", "code_exec", "read_file", "write_file", "edit_file", "glob", "grep", "web_fetch", "browser_navigate", "browser_read", "browser_click", "browser_type", "browser_screenshot", "browser_download"}, stateTools...),
		MaxTurns:        DefaultMaxTurns,
		Network:         NetworkScope,
		EngagementGated: true,
		RequiresExploit: true,
		section:         exploitDevSection,
	},
	{
		Name:        "log-triage",
		Description: "Read-only log and forensic triage: correlate events, extract indicators, build a timeline.",
		Tools:       append([]string{"read_file", "glob", "grep", "code_exec"}, stateTools...),
		MaxTurns:    DefaultMaxTurns,
		Network:     NetworkNone,
		section:     logTriageSection,
	},
	{
		Name:            "webapp",
		Description:     "Test a web application inside the engagement: crawl, capture, and replay over HTTP(S). Engagement-gated.",
		Tools:           append(append([]string{"web_fetch", "web_search", "bash", "read_file", "glob", "grep"}, append(agent.BrowserToolNames(), interceptProxyTools...)...), stateTools...),
		MaxTurns:        DefaultMaxTurns,
		Network:         NetworkScope,
		EngagementGated: true,
		section:         webappSection,
	},
	{
		Name:            "identity",
		Description:     "Enumerate Active Directory and map the path into the domain. Engagement-gated.",
		Tools:           append([]string{"bash", "code_exec", "read_file", "write_file", "glob", "grep"}, stateTools...),
		MaxTurns:        DefaultMaxTurns,
		Network:         NetworkScope,
		EngagementGated: true,
		section:         identitySection,
	},
	{
		Name:            "post-exploit",
		Description:     "From an established foothold: privilege escalation, lateral movement, and documentation. Engagement-gated, needs exploit_allowed.",
		Tools:           append([]string{"bash", "code_exec", "read_file", "write_file", "edit_file", "glob", "grep", "web_fetch"}, stateTools...),
		MaxTurns:        DefaultMaxTurns,
		Network:         NetworkScope,
		EngagementGated: true,
		RequiresExploit: true,
		section:         postExploitSection,
	},
	{
		Name:            "critic",
		Description:     "Judge the engagement record read-only and return a verdict block. Engagement-gated.",
		Tools:           append([]string{"read_file", "glob", "grep"}, stateReadTools...),
		MaxTurns:        DefaultMaxTurns,
		Network:         NetworkNone,
		EngagementGated: true,
		section:         criticSection,
	},
}

// Presets returns a copy of the built-in registry, in stable order.
func Presets() []Preset {
	out := make([]Preset, len(presets))
	copy(out, presets)
	return out
}

// Names returns the built-in role names, in stable order.
func Names() []string {
	out := make([]string, 0, len(presets))
	for _, p := range presets {
		out = append(out, p.Name)
	}
	return out
}

// Lookup returns the preset with the given role name.
func Lookup(name string) (Preset, bool) {
	for _, p := range presets {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}

// available is the sorted role list for error messages.
func available() string {
	names := Names()
	sort.Strings(names)
	return fmt.Sprintf("%v", names)
}

// ToolDescription is the model-facing description of the delegation tool: the
// built-in roles and what each is for. It is derived from the preset registry
// so the tool's advertised roles can never drift from the roles that exist.
func ToolDescription() string {
	var b strings.Builder
	b.WriteString("Dispatch a scoped subagent to work a task in an isolated context and return its report. Roles:")
	for _, p := range presets {
		b.WriteString("\n- " + p.Name + ": " + p.Description)
	}
	b.WriteString("\nIndependent tasks may be dispatched together in one turn: several dispatch_subagent calls in one assistant turn run concurrently, up to four at once.")
	b.WriteString("\nThe subagent cannot delegate further; its tool calls pass the same policy engine and its permission prompts surface to the operator.")
	return b.String()
}

// engagementFrame is the frozen posture block stamped into a specialist run's
// system prompt at dispatch (docs/specialist-subagents.md §4). It carries the
// mode, the engagement's name, and the ROE posture rendered by
// agent.EngagementContext.Posture — the same function the main prompt's §7.4
// scope summary reads — so the posture sentence is byte-identical in both
// places. It never carries a target, a credential, a digest entry, or anything
// from the audit.
type engagementFrame struct {
	// Mode is the harness mode the run was dispatched under.
	Mode string
	// Name is the engagement file's label.
	Name string
	// Posture is the shared posture rendering, with its absent shapes spelled
	// out ("unbounded", "none") so the frame is complete on its own.
	Posture agent.ROEPosture
}

// renderFrame renders the engagement frame for one context. The frame is
// advisory in exactly the way the §7.4 summary is: it changes what the model
// attempts, never what is allowed.
func renderFrame(mode string, ctx *agent.EngagementContext) (string, error) {
	posture := ctx.Posture()
	if posture.Window == "" {
		posture.Window = "time window: unbounded"
	}
	if posture.Expiry == "" {
		posture.Expiry = "expiry: none"
	}
	tmpl, err := template.New("frame").Parse(frameTemplate)
	if err != nil {
		return "", fmt.Errorf("subagent: parse engagement frame: %w", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, engagementFrame{Mode: mode, Name: ctx.Name, Posture: posture}); err != nil {
		return "", fmt.Errorf("subagent: render engagement frame: %w", err)
	}
	return buf.String(), nil
}
