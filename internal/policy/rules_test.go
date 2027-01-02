package policy

import (
	"testing"

	"github.com/mobley-trent/styx-agent/internal/apispec"
	"github.com/mobley-trent/styx-agent/internal/parsers"
)

// TestBrowserToolsPromptInBothModes pins the browser's rule shape
// (docs/browser-and-proxy.md §6): a network capability prompts in both modes,
// and engagement scope — never the mode flag — is what widens a navigate.
func TestBrowserToolsPromptInBothModes(t *testing.T) {
	for _, mode := range []Mode{ModeSafe, ModeEngagement} {
		table := DefaultRules(mode)
		for _, name := range []string{"browser_navigate", "browser_read", "browser_click", "browser_type", "browser_screenshot", "browser_download"} {
			if got := table.resolve(Call{Tool: name}, VerdictDeny); got.Verdict != VerdictPrompt {
				t.Errorf("mode %q: %s verdict = %q, want prompt", mode, name, got.Verdict)
			}
		}
	}
}

func TestRuleTableResolvePrecedence(t *testing.T) {
	// deny > prompt > allow among matching rules, regardless of order (§6.1).
	tests := []struct {
		name  string
		rules []Rule
		call  Call
		def   Action
		want  Verdict
	}{
		{
			name: "deny beats allow",
			rules: []Rule{
				{Tool: "bash", Action: VerdictAllow},
				{Tool: "bash", Action: VerdictDeny},
			},
			call: Call{Tool: "bash"},
			def:  VerdictPrompt,
			want: VerdictDeny,
		},
		{
			name: "prompt beats allow",
			rules: []Rule{
				{Tool: "bash", Action: VerdictAllow},
				{Tool: "bash", Action: VerdictPrompt},
			},
			call: Call{Tool: "bash"},
			def:  VerdictAllow,
			want: VerdictPrompt,
		},
		{
			name: "deny beats prompt beats allow in any order",
			rules: []Rule{
				{Tool: "bash", Action: VerdictAllow},
				{Tool: "bash", ParamPtr: "command", Action: VerdictPrompt},
				{Tool: "bash", ParamPtr: "command", Action: VerdictDeny},
			},
			call: Call{Tool: "bash", Params: map[string]any{"command": "ls"}},
			def:  VerdictAllow,
			want: VerdictDeny,
		},
		{
			name:  "no match falls to default",
			rules: []Rule{{Tool: "bash", Action: VerdictDeny}},
			call:  Call{Tool: "web_fetch"},
			def:   VerdictPrompt,
			want:  VerdictPrompt,
		},
		{
			name:  "param glob mismatch means rule does not apply",
			rules: []Rule{{Tool: "bash", ParamPtr: "cwd", Action: VerdictDeny}},
			call:  Call{Tool: "bash", Params: map[string]any{"command": "ls"}},
			def:   VerdictAllow,
			want:  VerdictAllow,
		},
		{
			name:  "empty ParamPtr matches params and absence",
			rules: []Rule{{Tool: "web_fetch", Action: VerdictDeny}},
			call:  Call{Tool: "web_fetch"},
			def:   VerdictAllow,
			want:  VerdictDeny,
		},
		{
			name:  "tool wildcard matches MCP-style names",
			rules: []Rule{{Tool: "mcp__*", Action: VerdictPrompt}},
			call:  Call{Tool: "mcp__nmap_scan"},
			def:   VerdictAllow,
			want:  VerdictPrompt,
		},
		{
			name:  "tool star matches anything",
			rules: []Rule{{Tool: "*", Action: VerdictDeny}},
			call:  Call{Tool: "anything"},
			def:   VerdictAllow,
			want:  VerdictDeny,
		},
		{
			name:  "allow matches only the allow rule",
			rules: []Rule{{Tool: "bash", Action: VerdictAllow}},
			call:  Call{Tool: "bash"},
			def:   VerdictPrompt,
			want:  VerdictAllow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := &RuleTable{Rules: tt.rules}
			got := table.resolve(tt.call, tt.def)
			if got.Verdict != tt.want {
				t.Errorf("resolve() = %v (%s), want %v", got.Verdict, got.Reason, tt.want)
			}
			if got.Verdict == tt.def && tt.want == tt.def && len(tt.rules) > 0 {
				if got.Reason != ReasonDefaultTable {
					t.Errorf("resolve() reason = %s, want default-table when nothing matched", got.Reason)
				}
			}
		})
	}
}

func TestDefaultRules(t *testing.T) {
	tests := []struct {
		name string
		mode Mode
		tool string
		want Verdict
	}{
		// Safe mode: permissive reads, guarded writes/exec/network (§6.2).
		{name: "safe: read_file allows", mode: ModeSafe, tool: "read_file", want: VerdictAllow},
		{name: "safe: glob allows", mode: ModeSafe, tool: "glob", want: VerdictAllow},
		{name: "safe: grep allows", mode: ModeSafe, tool: "grep", want: VerdictAllow},
		{name: "safe: write prompts", mode: ModeSafe, tool: "write_file", want: VerdictPrompt},
		{name: "safe: edit prompts", mode: ModeSafe, tool: "edit_file", want: VerdictPrompt},
		{name: "safe: bash prompts", mode: ModeSafe, tool: "bash", want: VerdictPrompt},
		{name: "safe: code_exec prompts", mode: ModeSafe, tool: "code_exec", want: VerdictPrompt},
		{name: "safe: web_fetch prompts", mode: ModeSafe, tool: "web_fetch", want: VerdictPrompt},
		{name: "safe: ssh_logs prompts", mode: ModeSafe, tool: "ssh_logs", want: VerdictPrompt},
		{name: "safe: subagent dispatch prompts", mode: ModeSafe, tool: "dispatch_subagent", want: VerdictPrompt},
		// Delegation authorizes nothing, so engagement mode allows and audits
		// it (ADR-0016, docs/specialist-subagents.md §6.2).
		{name: "engagement: subagent dispatch allows", mode: ModeEngagement, tool: "dispatch_subagent", want: VerdictAllow},
		{name: "safe: skill allows", mode: ModeSafe, tool: "skill", want: VerdictAllow},
		{name: "safe: unknown tool falls to default prompt", mode: ModeSafe, tool: "mcp__unknown", want: VerdictPrompt},

		// Engagement defaults are identical: the mode flag alone widens
		// nothing (§6.2); only scope matches widen.
		{name: "engagement: write still prompts", mode: ModeEngagement, tool: "write_file", want: VerdictPrompt},
		{name: "engagement: bash still prompts", mode: ModeEngagement, tool: "bash", want: VerdictPrompt},
		{name: "engagement: read still allows", mode: ModeEngagement, tool: "read_file", want: VerdictAllow},

		// Engagement state is the decided mode difference: safe mode has no
		// store to touch, so the surface is denied; engagement mode allows it,
		// audited, writes included (docs/engagement-state.md §7).
		{name: "safe: state_query denies", mode: ModeSafe, tool: "state_query", want: VerdictDeny},
		{name: "safe: state_update denies", mode: ModeSafe, tool: "state_update", want: VerdictDeny},
		{name: "engagement: state_query allows", mode: ModeEngagement, tool: "state_query", want: VerdictAllow},
		{name: "engagement: state_update allows", mode: ModeEngagement, tool: "state_update", want: VerdictAllow},

		// The attack-path suggestion is a read of the local record, gated the
		// same way (docs/attack-paths.md §6).
		{name: "safe: attack_path_suggest denies", mode: ModeSafe, tool: "attack_path_suggest", want: VerdictDeny},
		{name: "engagement: attack_path_suggest allows", mode: ModeEngagement, tool: "attack_path_suggest", want: VerdictAllow},
		{name: "safe: exploit_plan_suggest denies", mode: ModeSafe, tool: "exploit_plan_suggest", want: VerdictDeny},
		{name: "engagement: exploit_plan_suggest allows", mode: ModeEngagement, tool: "exploit_plan_suggest", want: VerdictAllow},

		// The parser tools are the same mode difference, for the same reason: a
		// parse writes engagement state, and safe mode has none
		// (docs/parser-tool-contracts.md §9).
		{name: "safe: nmap_parse denies", mode: ModeSafe, tool: "nmap_parse", want: VerdictDeny},
		{name: "safe: nuclei_parse denies", mode: ModeSafe, tool: "nuclei_parse", want: VerdictDeny},
		{name: "safe: sqlmap_parse denies", mode: ModeSafe, tool: "sqlmap_parse", want: VerdictDeny},
		{name: "safe: gobuster_parse denies", mode: ModeSafe, tool: "gobuster_parse", want: VerdictDeny},
		{name: "safe: cme_parse denies", mode: ModeSafe, tool: "cme_parse", want: VerdictDeny},
		{name: "safe: bloodhound_parse denies", mode: ModeSafe, tool: "bloodhound_parse", want: VerdictDeny},
		{name: "engagement: nmap_parse allows", mode: ModeEngagement, tool: "nmap_parse", want: VerdictAllow},
		{name: "engagement: bloodhound_parse allows", mode: ModeEngagement, tool: "bloodhound_parse", want: VerdictAllow},

		// `api_spec_load` is the same mode difference: safe mode has no pool to
		// check a declaration against and no store for the host it declares
		// (docs/api-spec-targets.md §8, ADR-0014).
		{name: "safe: api_spec_load denies", mode: ModeSafe, tool: "api_spec_load", want: VerdictDeny},
		{name: "engagement: api_spec_load allows", mode: ModeEngagement, tool: "api_spec_load", want: VerdictAllow},

		// The capture-reading proxy tools are state_query-shaped: safe mode has
		// no capture to read, and engagement mode allows them, audited
		// (docs/browser-and-proxy.md §6).
		{name: "safe: proxy_history denies", mode: ModeSafe, tool: "proxy_history", want: VerdictDeny},
		{name: "engagement: proxy_history allows", mode: ModeEngagement, tool: "proxy_history", want: VerdictAllow},
		{name: "safe: proxy_exchange denies", mode: ModeSafe, tool: "proxy_exchange", want: VerdictDeny},
		{name: "engagement: proxy_exchange allows", mode: ModeEngagement, tool: "proxy_exchange", want: VerdictAllow},
		{name: "safe: proxy_replay prompts", mode: ModeSafe, tool: "proxy_replay", want: VerdictPrompt},
		{name: "engagement: proxy_replay prompts targetless", mode: ModeEngagement, tool: "proxy_replay", want: VerdictPrompt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := DefaultRules(tt.mode)
			got := table.resolve(Call{Tool: tt.tool}, VerdictPrompt)
			if got.Verdict != tt.want {
				t.Errorf("DefaultRules(%s).resolve(%s) = %v, want %v", tt.mode, tt.tool, got.Verdict, tt.want)
			}
		})
	}

	// The tables are identical rule for rule, with two deliberate exceptions:
	// the engagement-state surface and the parser tools that write it, which
	// safe mode denies because there is no store to touch
	// (docs/engagement-state.md §7, docs/parser-tool-contracts.md §9), and
	// delegation, which safe mode prompts and engagement mode allows
	// (ADR-0016). Everything else holds the §6.2 invariant that the mode flag
	// alone widens nothing.
	safe := DefaultRules(ModeSafe)
	eng := DefaultRules(ModeEngagement)
	if len(safe.Rules) != len(eng.Rules) {
		t.Fatalf("default tables differ in length: safe=%d engagement=%d", len(safe.Rules), len(eng.Rules))
	}
	for i := range safe.Rules {
		if safe.Rules[i] == eng.Rules[i] {
			continue
		}
		switch {
		case isStateTool(safe.Rules[i].Tool):
			if safe.Rules[i].Action != VerdictDeny || eng.Rules[i].Action != VerdictAllow {
				t.Errorf("state rule %d = %v in safe mode, %v in engagement mode; want deny then allow",
					i, safe.Rules[i].Action, eng.Rules[i].Action)
			}
		case safe.Rules[i].Tool == "dispatch_subagent":
			if safe.Rules[i].Action != VerdictPrompt || eng.Rules[i].Action != VerdictAllow {
				t.Errorf("delegation rule %d = %v in safe mode, %v in engagement mode; want prompt then allow",
					i, safe.Rules[i].Action, eng.Rules[i].Action)
			}
		case safe.Rules[i].Tool == "web_search":
			// Public-source reach is the third fork: safe mode has no written
			// permission to stand behind, so it prompts; engagement mode allows
			// only after ROE.Check has bound the call to roe.osint_allowed
			// (ADR-0018, docs/web-search-and-osint.md §4).
			if safe.Rules[i].Action != VerdictPrompt || eng.Rules[i].Action != VerdictAllow {
				t.Errorf("search rule %d = %v in safe mode, %v in engagement mode; want prompt then allow",
					i, safe.Rules[i].Action, eng.Rules[i].Action)
			}
		default:
			t.Errorf("default table rule %d differs between modes: %+v vs %+v", i, safe.Rules[i], eng.Rules[i])
		}
	}
}

// isStateTool reports whether a tool name writes or reads engagement state:
// the state tools, the advisory attack-path suggestion, and the six parsers,
// which are denied together in safe mode and allowed together in engagement
// mode.
func isStateTool(tool string) bool {
	if tool == "state_query" || tool == "state_update" || tool == "attack_path_suggest" || tool == "exploit_plan_suggest" {
		return true
	}
	if tool == "proxy_history" || tool == "proxy_exchange" {
		return true
	}
	if tool == apispec.ToolName {
		return true
	}
	return parsers.Known(tool)
}

func TestDefaultRulesUnknownModePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Errorf("DefaultRules(Mode(\"bogus\")) did not panic")
		}
	}()
	DefaultRules(Mode("bogus"))
}

func TestOverlay(t *testing.T) {
	base := DefaultRules(ModeSafe)
	project := []Rule{
		// Widen: allow prompt→allow for bash. The base table's bash rule
		// matches without params, so the overlay rule also matches without
		// params — equal precedence, later (project) rule wins the tie.
		{Tool: "bash", Action: VerdictAllow, Source: "project"},
		// Widen via param glob: read_file gains an allow rule for a specific
		// path shape (base already allows read_file; this asserts coexistence).
		{Tool: "read_file", ParamPtr: "path", Action: VerdictAllow, Source: "project"},
		// Narrow: deny a dangerous tool outright.
		{Tool: "ssh_logs", Action: VerdictDeny, Source: "project"},
	}
	merged := base.Overlay(project)
	// bash and ssh_logs rules replace their base counterparts by key
	// (project wins); the read_file param-glob rule appends.
	if merged.Len() != base.Len()+1 {
		t.Fatalf("overlay length = %d, want %d (2 replacements, 1 append)", merged.Len(), base.Len()+1)
	}

	tests := []struct {
		name string
		call Call
		want Verdict
	}{
		{name: "project widens bash to allow", call: Call{Tool: "bash", Params: map[string]any{"command": "go test ./..."}}, want: VerdictAllow},
		{name: "param-glob allow keeps read_file allowed", call: Call{Tool: "read_file", Params: map[string]any{"path": "src/main.go"}}, want: VerdictAllow},
		{name: "project narrows ssh_logs to deny", call: Call{Tool: "ssh_logs"}, want: VerdictDeny},
		{name: "untouched tool keeps default", call: Call{Tool: "write_file"}, want: VerdictPrompt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := merged.resolve(tt.call, VerdictPrompt)
			if got.Verdict != tt.want {
				t.Errorf("overlay resolve(%s) = %v, want %v", tt.call.Tool, got.Verdict, tt.want)
			}
		})
	}

	// Narrowing by param glob composes with widening by tool glob: with both
	// project rules present, the deny on bash/command out-ranks the
	// tool-level allow for any call carrying a command (deny > allow),
	// because resolution is precedence-based over all matching rules.
	narrowed := base.Overlay([]Rule{
		{Tool: "bash", Action: VerdictAllow, Source: "project"},
		{Tool: "bash", ParamPtr: "command", Action: VerdictDeny, Source: "project"},
	})
	if got := narrowed.resolve(Call{Tool: "bash", Params: map[string]any{"command": "rm -rf /"}}, VerdictPrompt); got.Verdict != VerdictDeny {
		t.Errorf("bash with command = %v, want deny (deny out-ranks allow)", got.Verdict)
	}

	// The base table must be untouched by merging (Overlay returns a copy).
	if got := base.resolve(Call{Tool: "ssh_logs"}, VerdictPrompt); got.Verdict != VerdictPrompt {
		t.Errorf("base table mutated by Overlay: ssh_logs = %v, want prompt", got.Verdict)
	}
	if got := base.resolve(Call{Tool: "bash", Params: map[string]any{"command": "ls"}}, VerdictPrompt); got.Verdict != VerdictPrompt {
		t.Errorf("base table mutated by Overlay: bash = %v, want prompt", got.Verdict)
	}
}

func TestGlobMatchTool(t *testing.T) {
	tests := []struct {
		pattern string
		tool    string
		want    bool
	}{
		{"bash", "bash", true},
		{"bash", "web_fetch", false},
		{"*", "bash", true},
		{"*", "", false},
		{"mcp__*", "mcp__nmap", true},
		{"mcp__*", "builtin", false},
		{"**", "a/b", true},
		{"**", "", true},
		{"a/**", "a", true},     // ** matches zero segments
		{"a/**/c", "a/c", true}, // zero segments in the middle
		{"a/**/c", "a/b/c", true},
		{"a/*", "a", false}, // * needs exactly one segment
		{"a/*", "a/b/c", false},
	}
	for _, tt := range tests {
		if got := globMatch(tt.pattern, tt.tool); got != tt.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", tt.pattern, tt.tool, got, tt.want)
		}
	}
}
