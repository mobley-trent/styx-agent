package agent

import (
	"bytes"
	_ "embed"
	"fmt"
	"strings"
	"text/template"

	"github.com/mobley-trent/styx-agent/internal/policy"
	"github.com/mobley-trent/styx-agent/internal/skillpacks"
)

// Prompt sections are data, never Go string literals (§2): the prompt golden
// snapshots and the future eval seam both depend on the prompt being
// assembled from files.
//
//go:embed promptdata/identity.md
var identitySection string

//go:embed promptdata/harness.md
var harnessSection string

//go:embed promptdata/engagement.md.tmpl
var engagementTemplate string

//go:embed promptdata/memory.md.tmpl
var memoryTemplate string

//go:embed promptdata/sandbox.md.tmpl
var sandboxTemplate string

// EngagementContext is the advisory scope summary the harness injects into
// the system prompt when an engagement is active (§7.4). It is enforcement's
// shadow, never its substitute: the policy engine and the container egress
// layer are what actually bound the run.
type EngagementContext struct {
	// Name is the engagement file's label.
	Name string
	// Targets is the authorization pool exactly as declared (advisory).
	Targets []string
	// ExploitAllowed mirrors roe.exploit_allowed.
	ExploitAllowed bool
	// ExploitAuto mirrors roe.exploitation_autonomy: true when the level is
	// auto, so the summary can say an in-scope exploit is approved without a
	// prompt (docs/exploitation-phase.md §7).
	ExploitAuto bool
	// DestructiveForbidden mirrors roe.destructive_forbidden.
	DestructiveForbidden bool
	// Expires is the rendered expiry, empty when the file is evergreen.
	Expires string
	// TimeWindow is the rendered ROE time window ("08:00–18:00
	// America/New_York"), empty when the file declares none.
	TimeWindow string
	// OSINTAllowed mirrors roe.osint_allowed: whether a public-reach call — a
	// search query handed to a provider — is authorized (ADR-0018).
	OSINTAllowed bool
	// Changed are the operations a diff-scoped run's change touched on the
	// narrowed hosts, as "POST /users/{id}" (docs/api-spec-targets.md §5.3).
	// They aim the run at the change and authorize nothing: scope stays
	// host-level.
	Changed []string
}

// ROEPosture is the rules-of-engagement posture, rendered once and read by two
// consumers: the main prompt's §7.4 scope summary and a specialist run's
// engagement frame (docs/specialist-subagents.md §4). One renderer, two
// consumers, so the posture sentence is byte-identical in both places.
//
// The posture carries no target, no secret, and nothing from the audit: it is
// what the operator authorized in the abstract, never the authorization list.
type ROEPosture struct {
	// Exploit is the exploit-class tooling sentence.
	Exploit string
	// Window is the time-window sentence, empty when the file declares none.
	Window string
	// Expiry is the expiry sentence, empty when the file is evergreen.
	Expiry string
	// OSINT is the public-source reach sentence (§7.4): whether a search query
	// may leave the machine (ADR-0018).
	OSINT string
}

// Posture renders the engagement's ROE posture. It is the same function the
// engagement frame of a specialist run consumes, so the two renderings can
// never disagree about what the operator authorized.
func (c EngagementContext) Posture() ROEPosture {
	p := ROEPosture{
		Exploit: "exploit-class tooling: " + c.exploitPosture(),
		OSINT:   "public-source reach: " + c.osintPosture(),
	}
	if c.TimeWindow != "" {
		p.Window = "time window: " + c.TimeWindow
	}
	if c.Expires != "" {
		p.Expiry = "expiry: " + c.Expires
	}
	return p
}

// exploitPosture is the exploit-class tooling posture: the master ROE gate,
// worded by the exploitation autonomy level (docs/exploitation-phase.md §7).
func (c EngagementContext) exploitPosture() string {
	switch {
	case !c.ExploitAllowed:
		return "forbidden"
	case c.ExploitAuto:
		return "allowed (auto-approved in scope)"
	default:
		return "allowed (prompts in scope)"
	}
}

// osintPosture is the public-source reach posture: the osint_allowed flag,
// which is absent-or-false by default (ADR-0018).
func (c EngagementContext) osintPosture() string {
	if !c.OSINTAllowed {
		return "forbidden (roe.osint_allowed is absent or false)"
	}
	return "allowed (roe.osint_allowed)"
}

// engagementPrompt is the engagement template's data: the context itself plus
// the posture lines it renders, so the template never re-derives a sentence the
// frame renders elsewhere.
type engagementPrompt struct {
	*EngagementContext
	Posture ROEPosture
}

// PromptInput is everything the byte-stable prefix is assembled from (§3.3,
// §7.4). It is fixed at session start and never mutated mid-session, so
// DeepSeek's exact-prefix cache stays warm.
type PromptInput struct {
	// Mode is the harness mode the session started in.
	Mode policy.Mode
	// Engagement is the active engagement's scope summary, nil in safe mode.
	Engagement *EngagementContext
	// Memory is the project's STYX.md contents, empty when absent.
	Memory string
	// Packs is the harness-decided pack detection (§8.2), resolved once at
	// session start / gate activation. Coding is always injected; each
	// security pack's full section replaces its compact section when its
	// trigger fired. The model never selects packs.
	Packs skillpacks.Detection
	// Sandbox is the session image's toolset declaration, nil when the harness
	// cannot describe it. The pinned image's is compiled into the binary, so it
	// rides this prefix; an operator-pinned image's is unknown until its
	// container starts and arrives as turn content instead
	// (docs/sandbox-image.md §9).
	Sandbox *SandboxToolset
}

// SandboxToolset is what the session image declares about itself. It is
// rendered into the prompt so that "run nmap, then nmap_parse it" is stated in
// one breath.
type SandboxToolset struct {
	// Image is the pinned reference the tools run inside.
	Image string
	// ImageVersion is the image's own contract version.
	ImageVersion string
	// Tools is the declared scanner list, in the image's order.
	Tools []SandboxTool
	// Unknown marks an operator-pinned image the harness cannot describe.
	Unknown bool
}

// SandboxTool is one declared scanner and the parser tool that reads it, empty
// when no parser tool exists and the model parses the output itself.
type SandboxTool struct {
	Name    string
	Version string
	Parser  string
}

// BuildSystemPrompt renders the system prompt, the head of the byte-stable
// prefix. Sections are separated by a blank line and appear in a fixed order:
// identity, working rules, engagement context, project memory, then the skill
// pack sections (coding always, each security pack compact or full). Swap
// nothing in place — a change to this string is a change to the cache prefix
// and to the golden snapshot.
func BuildSystemPrompt(in PromptInput) (string, error) {
	sections := []string{identitySection, harnessSection}

	if in.Engagement != nil {
		rendered, err := render(engagementTemplate, engagementPrompt{EngagementContext: in.Engagement, Posture: in.Engagement.Posture()})
		if err != nil {
			return "", err
		}
		sections = append(sections, rendered)
	}
	if in.Sandbox != nil {
		rendered, err := render(sandboxTemplate, in.Sandbox)
		if err != nil {
			return "", err
		}
		sections = append(sections, rendered)
	}
	if memory := strings.TrimSpace(in.Memory); memory != "" {
		rendered, err := render(memoryTemplate, map[string]string{"Content": memory})
		if err != nil {
			return "", err
		}
		sections = append(sections, rendered)
	}

	// Skill packs: coding always, then each security pack's full section when
	// its domain is detected and its compact always-on section otherwise
	// (§8.2). The order is fixed, so the prefix stays byte-stable.
	sections = append(sections, skillpacks.Select(in.Packs).Sections()...)

	trimmed := make([]string, 0, len(sections))
	for _, s := range sections {
		if t := strings.Trim(s, "\n"); t != "" {
			trimmed = append(trimmed, t)
		}
	}
	// A trailing newline: the prompt is a document, and the separator between
	// sections is exactly one blank line.
	return strings.Join(trimmed, "\n\n") + "\n", nil
}

// render executes one embedded template.
func render(src string, data any) (string, error) {
	tmpl, err := template.New("section").Parse(src)
	if err != nil {
		return "", fmt.Errorf("agent: parse prompt template: %w", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("agent: render prompt section: %w", err)
	}
	return buf.String(), nil
}
