package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/transcript"
)

// liveGoldenDir holds the live region's golden renders. The clamp depends on
// the terminal height, so each shipped height owns one file.
var liveGoldenDir = filepath.Join("..", "testdata", "tui")

// plainLive is the live region as text: styling stripped and the status bar's
// width padding trimmed, so a golden reads like what the operator sees.
func plainLive(m *Model) string {
	lines := strings.Split(m.View().Content, "\n")
	for i, ln := range lines {
		lines[i] = strings.TrimRight(transcript.StripANSI(ln), " ")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
}

// liveFanOut starts four runs, gives each a transcript, and expands it, so the
// blocks together are taller than either golden terminal. The status counter is
// the one the case names.
func liveFanOut(t *testing.T, height int, runs string) *Model {
	t.Helper()
	h := newHarness(t)
	h.model.cfg.Status = func() Status {
		return Status{Mode: "engagement", Packs: "coding+red-team", Model: "deepseek-flash", Runs: runs}
	}
	// Warm the theme so the render is stable before the terminal answers.
	h.update(tea.WindowSizeMsg{Width: 80, Height: height})

	for i, role := range []string{"recon", "webapp", "identity", "critic"} {
		runID := fmt.Sprintf("%s-%d", role, i+1)
		h.update(EventMsg{Event: sessions.Event{
			Kind: sessions.KindSubagent, Subagent: role, RunID: runID, Detail: "start", Text: "work " + role,
		}})
		for line := 0; line < 10; line++ {
			h.update(EventMsg{Event: sessions.Event{
				Kind: sessions.KindToolResult, Subagent: role, RunID: runID, Tool: "read_file",
				Result: fmt.Sprintf("%s line %02d", role, line),
			}})
		}
		// Tab expands the most recently started block, so every block carries
		// its transcript into the clamps below.
		h.update(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	return h.model
}

// TestLiveRegionClamp pins docs/specialist-subagents.md §5.3's height clamp:
// blocks render in start order until the terminal's height is spent, then one
// line names the runs that did not fit and their roles. The golden files pin
// the clamp at 24 and 40 rows.
func TestLiveRegionClamp(t *testing.T) {
	cases := []struct {
		name   string
		height int
		runs   string
		golden string
	}{
		{name: "24 rows", height: 24, runs: "runs 4/4 (1 queued)", golden: "live-runs-24.txt"},
		{name: "40 rows", height: 40, runs: "runs 3/4 (1 queued)", golden: "live-runs-40.txt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := liveFanOut(t, tc.height, tc.runs)
			got := plainLive(m)

			// The region never renders taller than the terminal it sits in.
			if rows := strings.Count(got, "\n"); rows > tc.height {
				t.Errorf("live region rendered %d rows at height %d:\n%s", rows, tc.height, got)
			}
			if !strings.Contains(got, "more run") {
				t.Errorf("the clamp never fired at %d rows:\n%s", tc.height, got)
			}
			if !strings.Contains(got, tc.runs) {
				t.Errorf("status bar is missing %q:\n%s", tc.runs, got)
			}

			path := filepath.Join(liveGoldenDir, tc.golden)
			if *goldenUpdate {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatalf("write golden: %v", err)
				}
				return
			}
			//nolint:gosec // the golden path is built from test data above.
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden %s: %v (regenerate with `go test ./internal/tui -update`)", path, err)
			}
			if got != string(want) {
				t.Errorf("live region does not match %s:\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
			}
		})
	}
}

// TestCancelledRunGolden pins §5.3's cancelled block: a run a gate transition
// cancelled closes as cancelled with its reason, never as an error or a
// completed run.
func TestCancelledRunGolden(t *testing.T) {
	w := transcript.New(transcript.NewPlain())
	w.Width = 80
	w.Apply(sessions.Event{Kind: sessions.KindSubagent, Subagent: "identity", RunID: "identity-3", Detail: "start", Text: "enumerate the domain"})
	w.Apply(sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "identity", RunID: "identity-3", Detail: "cancel",
		Failure: "engagement deactivated",
	})
	got := strings.Join(w.Commit(), "\n") + "\n"

	path := filepath.Join(liveGoldenDir, "cancelled-run.txt")
	if *goldenUpdate {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	//nolint:gosec // the golden path is built from test data above.
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (regenerate with `go test ./internal/tui -update`)", path, err)
	}
	if got != string(want) {
		t.Errorf("cancelled run does not match %s:\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}
