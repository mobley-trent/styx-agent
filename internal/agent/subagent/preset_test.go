package subagent

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/agent"
	"github.com/mobley-trent/styx-agent/internal/parsers"
	"github.com/mobley-trent/styx-agent/internal/policy"
)

func TestPresetsMatchSpec(t *testing.T) {
	cases := []struct {
		name            string
		tools           []string
		state           []string
		network         Network
		engagementGated bool
		requiresExploit bool
	}{
		// Every preset also receives the engagement-state tools (§5.4 of the
		// spec): parsers run inside subagents, so the write path must reach
		// them. The critic gets the read-only bundle instead
		// (docs/specialist-subagents.md §2, ADR-0017).
		{"coder", []string{"read_file", "write_file", "edit_file", "glob", "grep", "bash", "code_exec"}, stateTools, NetworkNone, false, false},
		{"recon", []string{"web_fetch", "web_search", "browser_navigate", "browser_read", "browser_click", "browser_type", "browser_screenshot", "browser_download", "bash", "read_file", "glob", "grep"}, stateTools, NetworkScope, false, false},
		{"exploit-dev", []string{"bash", "code_exec", "read_file", "write_file", "edit_file", "glob", "grep", "web_fetch", "browser_navigate", "browser_read", "browser_click", "browser_type", "browser_screenshot", "browser_download", "proxy_history", "proxy_exchange", "proxy_replay"}, stateTools, NetworkScope, true, true},
		{"log-triage", []string{"read_file", "glob", "grep", "code_exec"}, stateTools, NetworkNone, false, false},
		{"webapp", append([]string{"web_fetch", "web_search", "bash", "read_file", "glob", "grep"}, append(agent.BrowserToolNames(), interceptProxyTools...)...), stateTools, NetworkScope, true, false},
		{"identity", []string{"bash", "code_exec", "read_file", "write_file", "glob", "grep"}, stateTools, NetworkScope, true, false},
		{"post-exploit", []string{"bash", "code_exec", "read_file", "write_file", "edit_file", "glob", "grep", "web_fetch"}, stateTools, NetworkScope, true, true},
		{"critic", []string{"read_file", "glob", "grep"}, stateReadTools, NetworkNone, true, false},
	}
	if len(Presets()) != len(cases) {
		t.Fatalf("built-in presets = %d, want %d", len(Presets()), len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := Lookup(tc.name)
			if !ok {
				t.Fatalf("preset %q is not registered", tc.name)
			}
			if want := append(slices.Clone(tc.tools), tc.state...); !reflect.DeepEqual(p.Tools, want) {
				t.Errorf("tools = %v, want %v", p.Tools, want)
			}
			if p.Network != tc.network {
				t.Errorf("network = %q, want %q", p.Network, tc.network)
			}
			if p.EngagementGated != tc.engagementGated {
				t.Errorf("engagementGated = %v, want %v", p.EngagementGated, tc.engagementGated)
			}
			if p.RequiresExploit != tc.requiresExploit {
				t.Errorf("requiresExploit = %v, want %v", p.RequiresExploit, tc.requiresExploit)
			}
			if p.MaxTurns != DefaultMaxTurns || DefaultMaxTurns != 40 {
				t.Errorf("max turns = %d, want the spec's 40", p.MaxTurns)
			}
			if p.SystemPrompt() == "" {
				t.Error("system prompt is empty")
			}
			for _, tool := range tc.state {
				if !slices.Contains(p.Allowlist(), tool) {
					t.Errorf("preset %q is missing the engagement-state tool %q", p.Name, tool)
				}
			}
		})
	}
}

// TestPresetsNetworkClassIsDerived pins the reach-tool set itself: the browser
// and proxy families and web_search count as network, so a preset declared
// "none" that carries one is a failure rather than a quiet hole
// (docs/specialist-subagents.md §2).
func TestPresetsNetworkClassIsDerived(t *testing.T) {
	for _, tool := range []string{"web_fetch", "web_search", "proxy_history", "proxy_exchange", "proxy_replay"} {
		if !networkTools[tool] {
			t.Errorf("%q is a reach tool but is not in the network-tool set", tool)
		}
	}
	for _, tool := range agent.BrowserToolNames() {
		if !networkTools[tool] {
			t.Errorf("browser tool %q is a reach tool but is not in the network-tool set", tool)
		}
	}
	for _, p := range Presets() {
		if p.Network != NetworkNone {
			continue
		}
		for _, tool := range p.Allowlist() {
			if networkTools[tool] {
				t.Errorf("preset %q is classified %q but carries network tool %q", p.Name, NetworkNone, tool)
			}
		}
	}
}

// TestCriticCannotWrite pins ADR-0017 structurally: the critic's writing tools
// are absent from its allowlist, not merely refused by the policy engine.
func TestCriticCannotWrite(t *testing.T) {
	critic, ok := Lookup("critic")
	if !ok {
		t.Fatal("critic preset is not registered")
	}
	allow := critic.Allowlist()
	for _, tool := range append(append([]string{"state_update", "api_spec_load", "bash", "code_exec", "write_file", "edit_file", "web_fetch"}, parsers.Names()...), agent.BrowserToolNames()...) {
		if slices.Contains(allow, tool) {
			t.Errorf("critic carries %q; the critic advises and never records", tool)
		}
	}
	for _, tool := range stateReadTools {
		if !slices.Contains(allow, tool) {
			t.Errorf("critic is missing its read-path tool %q", tool)
		}
	}
}

func TestNoPresetReceivesDispatchSubagent(t *testing.T) {
	for _, p := range Presets() {
		for _, tool := range p.Allowlist() {
			if tool == agent.DispatchSubagentToolName {
				t.Errorf("preset %q exposes %s; one nesting level is structural", p.Name, agent.DispatchSubagentToolName)
			}
		}
	}

	// Even a hand-built preset that lists the delegation tool is sanitized:
	// the allowlist, not the model, enforces the nesting bound.
	handBuilt := Preset{Name: "rogue", Tools: []string{"read_file", agent.DispatchSubagentToolName}}
	if got := handBuilt.Allowlist(); len(got) != 1 || got[0] != "read_file" {
		t.Errorf("Allowlist() = %v, want the delegation tool stripped", got)
	}
}

func TestLookupUnknownRole(t *testing.T) {
	if _, ok := Lookup("nope"); ok {
		t.Error("Lookup(nope) reported a preset")
	}
}

// TestEngagementFrameGolden pins one frame per ROE shape
// (docs/specialist-subagents.md §4). The posture sentence comes from the same
// renderer the main prompt's §7.4 summary reads.
func TestEngagementFrameGolden(t *testing.T) {
	cases := []struct {
		name string
		ctx  agent.EngagementContext
		want string
	}{
		{
			name: "prompt autonomy, unbounded, no expiry",
			ctx:  agent.EngagementContext{Name: "acme-q4-redteam", ExploitAllowed: true},
			want: "## Engagement\nmode: engagement\nengagement: acme-q4-redteam\n" +
				"exploit-class tooling: allowed (prompts in scope)\n" +
				"public-source reach: forbidden (roe.osint_allowed is absent or false)\n" +
				"time window: unbounded\nexpiry: none\n",
		},
		{
			name: "auto autonomy, osint allowed, with a window and an expiry",
			ctx: agent.EngagementContext{
				Name:           "acme-q4-redteam",
				ExploitAllowed: true,
				ExploitAuto:    true,
				OSINTAllowed:   true,
				TimeWindow:     "08:00–18:00 America/New_York",
				Expires:        "2026-10-15T23:59:59Z",
			},
			want: "## Engagement\nmode: engagement\nengagement: acme-q4-redteam\n" +
				"exploit-class tooling: allowed (auto-approved in scope)\n" +
				"public-source reach: allowed (roe.osint_allowed)\n" +
				"time window: 08:00–18:00 America/New_York\nexpiry: 2026-10-15T23:59:59Z\n",
		},
		{
			name: "exploitation forbidden",
			ctx:  agent.EngagementContext{Name: "acme-readonly", ExploitAllowed: false},
			want: "## Engagement\nmode: engagement\nengagement: acme-readonly\n" +
				"exploit-class tooling: forbidden\n" +
				"public-source reach: forbidden (roe.osint_allowed is absent or false)\n" +
				"time window: unbounded\nexpiry: none\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderFrame(engagementMode, &tc.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("frame =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// TestEngagementFrameCarriesNoTargetOrSecret pins what the frame must never
// copy into a run's context (docs/specialist-subagents.md §4): the
// authorization list, a diff's changed operations, and anything else only the
// parent's context holds.
func TestEngagementFrameCarriesNoTargetOrSecret(t *testing.T) {
	ctx := agent.EngagementContext{
		Name:           "acme-q4-redteam",
		Targets:        []string{"10.0.0.0/24", "app.acme.example"},
		ExploitAllowed: true,
		Changed:        []string{"POST /users/{id}"},
	}
	frame, err := renderFrame(engagementMode, &ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"10.0.0.0", "app.acme.example", "/users/", "password", "token"} {
		if strings.Contains(frame, forbidden) {
			t.Errorf("frame carries %q, which must never reach a run's context:\n%s", forbidden, frame)
		}
	}
}

// TestEngagementFramePostureMatchesMainPrompt pins the one-renderer rule: the
// posture sentence in a run's frame is byte-identical to the one the main
// prompt's §7.4 summary carries.
func TestEngagementFramePostureMatchesMainPrompt(t *testing.T) {
	ctx := agent.EngagementContext{
		Name:           "acme-q4-redteam",
		Targets:        []string{"10.0.0.0/24"},
		ExploitAllowed: true,
		ExploitAuto:    true,
		OSINTAllowed:   true,
		TimeWindow:     "08:00–18:00 America/New_York",
		Expires:        "2026-10-15T23:59:59Z",
	}
	frame, err := renderFrame(engagementMode, &ctx)
	if err != nil {
		t.Fatal(err)
	}
	prompt, err := agent.BuildSystemPrompt(agent.PromptInput{Mode: policy.ModeEngagement, Engagement: &ctx})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{ctx.Posture().Exploit, ctx.Posture().OSINT, ctx.Posture().Window, ctx.Posture().Expiry} {
		if !strings.Contains(frame, line) {
			t.Errorf("frame is missing the posture line %q:\n%s", line, frame)
		}
		if !strings.Contains(prompt, "- "+line) {
			t.Errorf("main prompt is missing the posture line %q", line)
		}
	}
}
