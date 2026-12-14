package policy

import (
	"strings"
	"testing"
	"time"
)

// searchCall is the targetless public-reach call web_search produces
// (ADR-0018).
func searchCall() Call {
	return Call{Tool: "web_search", PublicReach: true, Params: map[string]any{"query": "acme.example vpn cve"}}
}

// TestROEPublicReachGate pins the hard deny: roe.osint_allowed absent (zero
// value) forbids public reach, and the refusal names the key so it is
// actionable.
func TestROEPublicReachGate(t *testing.T) {
	tests := []struct {
		name    string
		roe     *ROE
		call    Call
		wantErr string
	}{
		{name: "absent flag denies", roe: &ROE{ExploitAllowed: true}, call: searchCall(), wantErr: "roe.osint_allowed"},
		{name: "explicit false denies", roe: &ROE{OSINTAllowed: false}, call: searchCall(), wantErr: "roe.osint_allowed"},
		{name: "true allows", roe: &ROE{OSINTAllowed: true}, call: searchCall()},
		{name: "nil ROE limits nothing", roe: nil, call: searchCall()},
		{
			name: "a target call is unaffected by the osint flag",
			roe:  &ROE{OSINTAllowed: false},
			call: Call{Tool: "web_fetch", ScopeTargets: []Target{{Addr: "10.0.0.5"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.roe.Check(tt.call, time.Now())
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ROE.Check() = %v, want no error", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ROE.Check() = nil, want a refusal naming %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to name %q", err, tt.wantErr)
			}
		})
	}
}

// TestPublicReachCountsAsNetwork pins the time_window interaction (ADR-0018:
// a windowed engagement does not search outside its hours).
func TestPublicReachCountsAsNetwork(t *testing.T) {
	if !searchCall().NetworkOrExec() {
		t.Error("a public-reach call is not classified as network; time_window would not bind it")
	}

	window := &TimeWindow{Start: "08:00", End: "18:00", TZ: "UTC"}
	roe := &ROE{OSINTAllowed: true, TimeWindow: window}
	outside := time.Date(2026, 1, 1, 23, 0, 0, 0, time.UTC)
	if err := roe.Check(searchCall(), outside); err == nil {
		t.Error("ROE.Check() allowed a search outside the time window")
	}
	inside := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if err := roe.Check(searchCall(), inside); err != nil {
		t.Errorf("ROE.Check() inside the window = %v, want no error", err)
	}
}

// TestWebSearchVerdictForksByMode pins the three-way outcome the design names
// (docs/web-search-and-osint.md §4): hard deny without the flag, allow in
// engagement mode, prompt in safe mode.
func TestWebSearchVerdictForksByMode(t *testing.T) {
	tests := []struct {
		name string
		mode Mode
		roe  *ROE
		want Verdict
	}{
		// Safe mode has no engagement file to carry a permission, so it asks
		// and carries no ROE at all.
		{name: "safe mode prompts", mode: ModeSafe, want: VerdictPrompt},
		{name: "engagement without the flag hard-denies", mode: ModeEngagement, roe: &ROE{OSINTAllowed: false}, want: VerdictDeny},
		{name: "engagement with the flag allows", mode: ModeEngagement, roe: &ROE{OSINTAllowed: true}, want: VerdictAllow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine, err := NewEngine(tt.mode,
				WithScope(emptyScope{}),
				WithROE(tt.roe),
			)
			if err != nil {
				t.Fatal(err)
			}
			got := engine.Decide(searchCall())
			if got.Verdict != tt.want {
				t.Fatalf("verdict = %q (%s), want %q", got.Verdict, got.Reason, tt.want)
			}
			if tt.want == VerdictDeny && got.Reason != ReasonROE {
				t.Errorf("deny reason = %q, want %q", got.Reason, ReasonROE)
			}
		})
	}
}

// TestProjectRuleCannotWidenPublicReach pins ADR-0018's hard-deny claim: the
// refusal arrives before the rule table, so no overlay can widen it.
func TestProjectRuleCannotWidenPublicReach(t *testing.T) {
	engine, err := NewEngine(ModeEngagement,
		WithScope(emptyScope{}),
		WithROE(&ROE{OSINTAllowed: false}),
		WithProjectRules([]Rule{{Tool: "web_search", Action: VerdictAllow, Source: "project"}}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := engine.Decide(searchCall()); got.Verdict != VerdictDeny {
		t.Errorf("verdict = %q, want the hard deny a project rule cannot widen", got.Verdict)
	}
}

// TestWebSearchRuleTable pins DefaultRules' web_search fork directly, so a
// table edit that drops the rule fails here rather than only at the engine.
func TestWebSearchRuleTable(t *testing.T) {
	tests := []struct {
		mode Mode
		want Verdict
	}{
		{mode: ModeSafe, want: VerdictPrompt},
		{mode: ModeEngagement, want: VerdictAllow},
	}
	for _, tt := range tests {
		got := DefaultRules(tt.mode).resolve(searchCall(), VerdictDeny)
		if got.Verdict != tt.want {
			t.Errorf("mode %q: web_search verdict = %q, want %q", tt.mode, got.Verdict, tt.want)
		}
	}
}

// emptyScope authorizes nothing: public reach never consults it.
type emptyScope struct{}

func (emptyScope) InScope(string) bool { return false }
