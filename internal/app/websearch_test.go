package app

import (
	"context"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/policy"
	"github.com/mobley-trent/styx-agent/internal/search"
)

// webSearchCall builds the policy call the loop builds for a web_search call,
// reading the classification off the registry's own tool instead of restating
// it: this is the app-wiring test, so registration, the PublicReach tag, and
// the tool's targetlessness all have to come from the built harness.
func webSearchCall(t *testing.T, h *Harness) policy.Call {
	t.Helper()
	tool, ok := h.Tools.Lookup("web_search")
	if !ok {
		t.Fatal("the built harness's registry has no web_search")
	}
	if tool.Targets != nil {
		t.Error("web_search declares Targets; a search has no destination to scope-check")
	}
	args := map[string]any{"query": "acme.example vpn cve", "max_results": 8}
	var targets []policy.Target
	if tool.Targets != nil {
		targets = tool.Targets(args)
	}
	return policy.Call{
		Tool:         tool.Name,
		Params:       args,
		ScopeTargets: targets,
		Destructive:  tool.Destructive,
		ExploitClass: tool.ExploitClass,
		PublicReach:  tool.PublicReach,
	}
}

// TestWebSearchProviderCarriesTheSessionCache pins where the cache sits: on the
// harness's provider, not on one tool build, so every tool list the session
// builds — a mode switch rebuilds them — asks the same cache
// (docs/web-search-and-osint.md §9).
func TestWebSearchProviderCarriesTheSessionCache(t *testing.T) {
	h, err := Build(context.Background(), buildOptions(t, t.TempDir(), fakemodel.New()))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	first := h.webSearchProvider()
	if _, ok := first.(*search.Cache); !ok {
		t.Fatalf("provider = %T, want the session cache over the Exa client", first)
	}
	if second := h.webSearchProvider(); second != first {
		t.Error("a second call built a new provider, so the cache would not outlast one tool build")
	}
}

// TestWebSearchResolvesOnABuiltHarness covers the three verdicts the ticket
// promises end to end (docs/web-search-and-osint.md §4, ADR-0018): the tool is
// registered on a built harness, and its own classification resolves through
// the engine the harness built — hard-denied without roe.osint_allowed, allowed
// in engagement mode with it, and prompted in safe mode, where no engagement
// file carries a permission.
func TestWebSearchResolvesOnABuiltHarness(t *testing.T) {
	t.Run("safe mode prompts", func(t *testing.T) {
		h, err := Build(context.Background(), buildOptions(t, t.TempDir(), fakemodel.New()))
		if err != nil {
			t.Fatalf("Build() = %v", err)
		}
		defer func() { _ = h.Close() }()

		if h.Mode != policy.ModeSafe {
			t.Fatalf("mode = %q, want safe", h.Mode)
		}
		got := h.Engine.Decide(webSearchCall(t, h))
		if got.Verdict != policy.VerdictPrompt {
			t.Errorf("safe-mode web_search = %v/%s, want prompt", got.Verdict, got.Reason)
		}
		if got.Reason != policy.ReasonRuleMatch {
			t.Errorf("safe-mode reason = %q, want the rule table's %q", got.Reason, policy.ReasonRuleMatch)
		}
	})

	t.Run("engagement without the flag hard-denies", func(t *testing.T) {
		opts := buildOptions(t, t.TempDir(), fakemodel.New())
		// The repo fixture declares no osint_allowed, so absence is exercised
		// on a real engagement file rather than a synthetic ROE.
		opts.Engagement = engagementFixture
		h, err := Build(context.Background(), opts)
		if err != nil {
			t.Fatalf("Build() = %v", err)
		}
		defer func() { _ = h.Close() }()

		got := h.Engine.Decide(webSearchCall(t, h))
		if got.Verdict != policy.VerdictDeny {
			t.Errorf("web_search without roe.osint_allowed = %v/%s, want the hard deny", got.Verdict, got.Reason)
		}
		if got.Reason != policy.ReasonROE {
			t.Errorf("deny reason = %q, want %q (a hard deny, never promptable)", got.Reason, policy.ReasonROE)
		}
		if !strings.Contains(h.Prompt, "public-source reach: forbidden") {
			t.Errorf("the §7.4 summary does not state the refusal:\n%s", h.Prompt)
		}
	})

	t.Run("engagement with the flag allows", func(t *testing.T) {
		dir := t.TempDir()
		opts := buildOptions(t, dir, fakemodel.New())
		opts.Engagement = writeFile(t, dir, "engagement.yaml", `apiVersion: styx.engagement/v1
name: acme-osint
operator: eddy
expires: 2026-10-15T23:59:59Z
targets:
  - 10.0.0.0/24
roe:
  exploit_allowed: false
  destructive_forbidden: true
  osint_allowed: true
`)
		h, err := Build(context.Background(), opts)
		if err != nil {
			t.Fatalf("Build() = %v", err)
		}
		defer func() { _ = h.Close() }()

		if got := h.Engine.Decide(webSearchCall(t, h)); got.Verdict != policy.VerdictAllow {
			t.Errorf("web_search with roe.osint_allowed = %v/%s, want allow", got.Verdict, got.Reason)
		}
		if !strings.Contains(h.Prompt, "public-source reach: allowed (roe.osint_allowed)") {
			t.Errorf("the §7.4 summary does not state the permission:\n%s", h.Prompt)
		}
	})
}

// TestWebSearchSuspendedOutsideTheTimeWindow pins the harness-level half of the
// time_window interaction (ADR-0018): with osint_allowed true, a windowed
// engagement still refuses a search outside its hours, because public reach
// counts as network.
func TestWebSearchSuspendedOutsideTheTimeWindow(t *testing.T) {
	dir := t.TempDir()
	opts := buildOptions(t, dir, fakemodel.New())
	// The pinned test clock is 12:00 UTC on 2026-10-01, so a morning-only
	// window is closed at decision time.
	opts.Engagement = writeFile(t, dir, "engagement.yaml", `apiVersion: styx.engagement/v1
name: acme-windowed
operator: eddy
expires: 2026-10-15T23:59:59Z
targets:
  - 10.0.0.0/24
roe:
  exploit_allowed: false
  destructive_forbidden: true
  osint_allowed: true
  time_window:
    start: "08:00"
    end: "11:00"
    tz: UTC
`)
	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	got := h.Engine.Decide(webSearchCall(t, h))
	if got.Verdict != policy.VerdictDeny || got.Reason != policy.ReasonROE {
		t.Errorf("web_search outside the window = %v/%s, want deny/roe", got.Verdict, got.Reason)
	}
}
