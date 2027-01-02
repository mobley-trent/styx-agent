package policy

import (
	"fmt"

	"github.com/mobley-trent/styx-agent/internal/apispec"
	"github.com/mobley-trent/styx-agent/internal/parsers"
)

// Action is a rule-table action (§6.1). A matched rule's action is the
// candidate verdict; precedence across matching rules is deny > prompt > allow.
type Action = Verdict

// Rule keys a tool call on tool name plus JSON-pointer parameter globs.
//
// Tool is a tool-name glob: '*' inside a segment matches any run of
// characters ("mcp__*"), '**' spans '/' segments, literals otherwise. An
// empty Tool pattern matches nothing (name the tool or use "*").
//
// ParamPtr is a glob over the JSON-pointer form of a parameter path ("the
// pointer minus its leading '/'", e.g. "command" for bash's command): '*'
// matches one path segment, '**' spans segments, an empty pattern matches
// any parameters. See MatchParamGlob for full semantics.
type Rule struct {
	// Tool pattern ("bash", "web_fetch", "mcp__*", "*").
	Tool string
	// ParamPtr is a glob over the JSON-pointer form of a parameter path
	// ("bash.command" style: the pointer minus its leading '/'). Empty means
	// any parameters.
	ParamPtr string
	// Action when both patterns match.
	Action Action
	// Source labels where the rule came from ("default", "project"); used in
	// diagnostics and tests, never consulted by matching.
	Source string
}

// RuleTable is an ordered collection of rules. Resolution is
// precedence-based (deny > prompt > allow) over all matching rules; rule
// order never affects the outcome.
type RuleTable struct {
	Rules []Rule
}

// Len reports the number of rules in the table.
func (t *RuleTable) Len() int { return len(t.Rules) }

// resolve returns the winning action for a call: the highest-precedence
// action among matching rules (deny > prompt > allow; §6.1), or the table's
// default when nothing matches.
func (t *RuleTable) resolve(call Call, def Action) VerdictResult {
	action, matched := matchBest(t.Rules, call)
	if !matched {
		return VerdictResult{def, ReasonDefaultTable}
	}
	return VerdictResult{action, ReasonRuleMatch}
}

// Precedence ranks: higher wins (deny > prompt > allow; §6.1).
const (
	rankAllow = iota
	rankPrompt
	rankDeny
)

func actionRank(a Action) int {
	switch a {
	case VerdictDeny:
		return rankDeny
	case VerdictPrompt:
		return rankPrompt
	case VerdictAllow:
		return rankAllow
	default:
		return -1
	}
}

// Overlay merges project rules over the table and returns the result
// (§6.1: "project rules may narrow defaults and may widen prompts to
// allows"). A project rule with the same key as a base rule — identical
// tool pattern and param pointer — replaces it ("project wins", the same
// overlay semantics as config); any other project rule is appended. The
// merged table then resolves by plain deny > prompt > allow, so:
//
//   - widen: a project {bash, "", allow} replaces the base {bash, "", prompt};
//   - narrow: a project deny on any key out-ranks everything it matches;
//   - ROE hard limits and scope checks live outside the table and can never
//     be weakened by any rule (§6.1).
func (t *RuleTable) Overlay(project []Rule) *RuleTable {
	merged := append([]Rule(nil), t.Rules...)
	for _, pr := range project {
		replaced := false
		for i, br := range merged {
			if br.Tool == pr.Tool && br.ParamPtr == pr.ParamPtr {
				merged[i] = pr
				replaced = true
				break
			}
		}
		if !replaced {
			merged = append(merged, pr)
		}
	}
	return &RuleTable{Rules: merged}
}

// DefaultRules returns the spec-defined default rule table for a mode (§6.1,
// §6.2). Safe mode: permissive reads, guarded writes/exec/network —
// consequential actions prompt. Engagement mode defaults are intentionally
// identical: engagement widens nothing by itself; only scope matches widen.
func DefaultRules(mode Mode) *RuleTable {
	if mode != ModeSafe && mode != ModeEngagement {
		panic(fmt.Sprintf("policy: unknown mode %q", mode))
	}
	// Delegation's verdict is mode-dependent (ADR-0016): safe mode has no
	// authorization at all, so it prompts; engagement mode allows and audits
	// it. The rule is settled before the table so the literal below can read it.
	dispatchAction := VerdictPrompt
	if mode == ModeEngagement {
		dispatchAction = VerdictAllow
	}
	// Web search's verdict forks by mode for the same reason (ADR-0018, §4 of
	// docs/web-search-and-osint.md): engagement mode has a written
	// osint_allowed permission behind it and allows, audited; safe mode has no
	// engagement file to carry one, so a human is asked.
	webSearchAction := VerdictPrompt
	if mode == ModeEngagement {
		webSearchAction = VerdictAllow
	}
	rules := []Rule{
		// Permissive reads.
		{Tool: "read_file", Action: VerdictAllow, Source: "default"},
		{Tool: "glob", Action: VerdictAllow, Source: "default"},
		{Tool: "grep", Action: VerdictAllow, Source: "default"},
		// Guarded writes: prompt by default.
		{Tool: "write_file", Action: VerdictPrompt, Source: "default"},
		{Tool: "edit_file", Action: VerdictPrompt, Source: "default"},
		// Guarded exec/network.
		{Tool: "bash", Action: VerdictPrompt, Source: "default"},
		{Tool: "code_exec", Action: VerdictPrompt, Source: "default"},
		{Tool: "web_fetch", Action: VerdictPrompt, Source: "default"},
		{Tool: "ssh_logs", Action: VerdictPrompt, Source: "default"},
		// Web search is targetless, so the table is what resolves it — but only
		// after ROE.Check has passed, which is where roe.osint_allowed binds
		// (ADR-0018: the permission, never the pool, authorizes disclosure).
		{Tool: "web_search", Action: webSearchAction, Source: "default"},
		// The browser is a network capability with the same shape as web_fetch:
		// it prompts in both modes, and engagement scope — never the mode flag —
		// is what widens a navigate whose host is in scope
		// (docs/browser-and-proxy.md §6). Only browser_navigate carries a scope
		// target; the action tools act on the page the model already read.
		{Tool: "browser_*", Action: VerdictPrompt, Source: "default"},
		// replay is web_fetch-shaped: a network capability that prompts in both
		// modes, widened only by an engagement scope match on url's host — never
		// by the mode flag alone (docs/browser-and-proxy.md §6).
		{Tool: "proxy_replay", Action: VerdictPrompt, Source: "default"},
		// Delegation authorizes nothing, so its verdict is mode-dependent: safe
		// mode has no authorization at all and prompts, engagement mode allows
		// and audits it (ADR-0016, docs/specialist-subagents.md §6.2). Every
		// call a run makes is still judged on its own.
		{Tool: "dispatch_subagent", Action: dispatchAction, Source: "default"},
		// Proposing a plan is read-only: it asks the operator for
		// turn-scoped pre-authorization and widens nothing by itself (§9.2).
		{Tool: "propose_plan", Action: VerdictAllow, Source: "default"},
		// Skill invocation returns workflow text only; widens nothing.
		{Tool: "skill", Action: VerdictAllow, Source: "default"},
	}

	// Engagement state is the local forensic record. In safe mode there is no
	// store to touch, so the surface is denied; in engagement mode both tools
	// are allowed and audited — writes included, because a prompt per state
	// write would be unworkable volume once parsers and subagents write
	// findings, and the audit trail is the control (docs/engagement-state.md §7).
	// Neither tool carries scope targets, so this is a rule-table matter alone
	// (§6.1 of the spec).
	stateAction := VerdictDeny
	if mode == ModeEngagement {
		stateAction = VerdictAllow
	}
	// The attack-path suggestion is a read of the local record, so it follows
	// the same mode difference and carries no scope targets either
	// (docs/attack-paths.md §6). The exploitation-plan ranking joins it for the
	// same reason: both are pure local reads of the record, and neither
	// schedules or pre-authorizes a step it suggests (docs/exploitation-phase.md
	// §4, ADR-0006).
	rules = append(rules,
		Rule{Tool: "state_query", Action: stateAction, Source: "default"},
		Rule{Tool: "state_update", Action: stateAction, Source: "default"},
		// The capture-reading proxy tools are state_query-shaped: they read a
		// record that only exists inside an engagement and reach no network, so
		// safe mode denies them and engagement allows them, audited
		// (docs/browser-and-proxy.md §6).
		Rule{Tool: "proxy_history", Action: stateAction, Source: "default"},
		Rule{Tool: "proxy_exchange", Action: stateAction, Source: "default"},
		Rule{Tool: "attack_path_suggest", Action: stateAction, Source: "default"},
		Rule{Tool: "exploit_plan_suggest", Action: stateAction, Source: "default"},
	)

	// The parser tools are engagement-gated the same way, and for the same
	// reason: a parse writes engagement state, so in safe mode there is nothing
	// for it to write. They carry no scope targets either — the artifact is a
	// local file and the parse reaches no network — so §6.1 handles them as a
	// rule-table matter alone, with no scope question
	// (docs/parser-tool-contracts.md §9).
	for _, name := range parsers.Names() {
		rules = append(rules, Rule{Tool: name, Action: stateAction, Source: "default"})
	}
	// `api_spec_load` is engagement-gated the same way: safe mode has no pool to
	// check a declaration against and no store for the host it declares
	// (docs/api-spec-targets.md §8, ADR-0014).
	rules = append(rules, Rule{Tool: apispec.ToolName, Action: stateAction, Source: "default"})
	return &RuleTable{Rules: rules}
}
