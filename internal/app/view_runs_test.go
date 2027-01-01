package app

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/sessions"
)

// childRunEvents is a session with four runs: a reported coder run with a
// refusal and usage, a failed recon run, a cancelled critic run, and a still
// open run. Concurrent runs interleave their inner events.
func childRunEvents() []sessions.Event {
	at := func(sec int) time.Time {
		return time.Date(2026, 11, 14, 9, 4, sec, 0, time.UTC)
	}
	return []sessions.Event{
		{Time: at(0), Kind: sessions.KindUser, Text: "fan out"},
		{Time: at(1), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "fix the failing parser test"},
		{Time: at(2), Kind: sessions.KindSubagent, Subagent: "recon", RunID: "recon-1", Detail: "start", Text: "enumerate 10.0.0.0/24"},
		{Time: at(3), Kind: sessions.KindAssistant, Subagent: "coder", RunID: "coder-1", Turn: 1, Text: "Parser test fails."},
		{Time: at(4), Kind: sessions.KindToolCall, Subagent: "coder", RunID: "coder-1", Turn: 1, Tool: "read_file", Params: map[string]any{"path": "parser_test.go"}, Verdict: "allow", Reason: "rule-match"},
		{Time: at(5), Kind: sessions.KindToolResult, Subagent: "recon", RunID: "recon-1", Turn: 1, Tool: "bash", Result: "10.0.0.7 up"},
		{Time: at(6), Kind: sessions.KindToolCall, Subagent: "coder", RunID: "coder-1", Turn: 3, Tool: "bash", Params: map[string]any{"command": "x"}, Verdict: "hard-deny", Reason: "roe"},
		{Time: at(7), Kind: sessions.KindUsage, Subagent: "coder", RunID: "coder-1", PromptTokens: 400, CompletionTokens: 33, CacheHitTokens: 300, CacheMissTokens: 100, Model: "deepseek-flash"},
		{Time: at(8), Kind: sessions.KindUsage, Subagent: "recon", RunID: "recon-1", PromptTokens: 900, CompletionTokens: 11, Model: "deepseek-flash"},
		{Time: at(9), Kind: sessions.KindSubagent, Subagent: "recon", RunID: "recon-1", Detail: "error", Failure: "boom"},
		{Time: at(10), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "root cause: off-by-one\nfixed the test"},
		{Time: at(10), Kind: sessions.KindEngagement, Engagement: "acme-q4"},
		{Time: at(11), Kind: sessions.KindSubagent, Subagent: "critic", RunID: "critic-1", Detail: "start", Text: "judge findings 1-3"},
		{Time: at(12), Kind: sessions.KindSubagent, Subagent: "critic", RunID: "critic-1", Detail: "cancel", Failure: "engagement deactivated"},
		{Time: at(13), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-2", Detail: "start", Text: "still running"},
		{Time: at(14), Kind: sessions.KindToolResult, Subagent: "coder", RunID: "coder-2", Turn: 1, Tool: "bash", Result: "partial"},
	}
}

func viewChildSession(t *testing.T) (dir, id, path string) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	writeReportStore(t, dir, "acme-q4")
	id, path = writeViewSession(t, dir, childRunEvents())
	return dir, id, path
}

func TestViewRunsIndex(t *testing.T) {
	dir, id, _ := viewChildSession(t)

	out, err := View(ViewOptions{ProjectDir: dir, Argument: id, Runs: true})
	if err != nil {
		t.Fatalf("View(--runs) = %v", err)
	}
	for _, want := range []string{
		"run", "role", "status", "turns", "refused", "brief",
		"coder-1", "coder", "reported", "fix the failing parser test",
		"recon-1", "failed", "enumerate 10.0.0.0/24",
		"critic-1", "cancelled", "judge findings 1-3",
		"coder-2", "incomplete", "still running",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("--runs output is missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "coder-1") > strings.Index(out, "recon-1") ||
		strings.Index(out, "recon-1") > strings.Index(out, "critic-1") {
		t.Errorf("--runs rows are not in start order:\n%s", out)
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("--runs output carries ANSI:\n%q", out)
	}
}

func TestViewRunsIndexEmpty(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	id, _ := writeViewSession(t, dir, []sessions.Event{{Kind: sessions.KindUser, Text: "hello"}})
	out, err := View(ViewOptions{ProjectDir: dir, Argument: id, Runs: true})
	if err != nil {
		t.Fatalf("View(--runs) = %v", err)
	}
	if out != "no child runs\n" {
		t.Errorf("empty --runs output = %q, want %q", out, "no child runs\n")
	}
}

func TestViewOneChildRun(t *testing.T) {
	dir, id, _ := viewChildSession(t)
	out, err := View(ViewOptions{ProjectDir: dir, Argument: id, RunID: "coder-1"})
	if err != nil {
		t.Fatalf("View(--run) = %v", err)
	}
	for _, want := range []string{
		"# Child run coder-1 — session " + id,
		"role coder · status reported",
		"started 2026-11-14T09:04:01Z",
		"closed 2026-11-14T09:04:10Z",
		"## Brief",
		"fix the failing parser test",
		"## Transcript",
		"read_file",
		"## Report",
		"root cause: off-by-one",
		"fixed the test",
		"## Refusals",
		"turn 3 · bash · hard-deny · roe",
		"## Totals",
		"tokens 433 (cache 300 hit / 100 miss)",
		"ran unasked 1 · operator-approved 0 · refused 1",
		"## Findings — engagement state at view time",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("child view is missing %q:\n%s", want, out)
		}
	}
	// Totals isolation: recon-1's 900 prompt tokens must not leak in.
	if strings.Contains(out, "tokens 911") || strings.Contains(out, "tokens 1344") {
		t.Errorf("child view folded another run's usage:\n%s", out)
	}
	if strings.Contains(out, "recon-1") {
		t.Errorf("child view leaked another run:\n%s", out)
	}
}

func TestViewChildRunOutcomes(t *testing.T) {
	dir, id, _ := viewChildSession(t)
	tests := []struct {
		runID string
		want  []string
	}{
		{"recon-1", []string{"status failed", "## Failure", "boom", "tokens 911"}},
		{"critic-1", []string{"status cancelled", "## Cancelled", "engagement deactivated", "no usage recorded"}},
		{"coder-2", []string{"status incomplete", "## Incomplete", "no report, error, or cancellation after the start at 2026-11-14T09:04:13Z", "no usage recorded"}},
	}
	for _, tt := range tests {
		t.Run(tt.runID, func(t *testing.T) {
			out, err := View(ViewOptions{ProjectDir: dir, Argument: id, RunID: tt.runID})
			if err != nil {
				t.Fatalf("View(--run %s) = %v", tt.runID, err)
			}
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("view(%s) is missing %q:\n%s", tt.runID, want, out)
				}
			}
			if tt.runID != "recon-1" {
				if !strings.Contains(out, "no usage recorded") {
					t.Errorf("view(%s) is missing the no-usage statement:\n%s", tt.runID, out)
				}
				if strings.Contains(out, "cost $") {
					t.Errorf("view(%s) printed a cost for a run with no usage:\n%s", tt.runID, out)
				}
			}
			if strings.Contains(out, "## Refusals") {
				t.Errorf("view(%s) printed ## Refusals with no refusals:\n%s", tt.runID, out)
			}
		})
	}
}

func TestViewChildRunResolutionErrors(t *testing.T) {
	dir, id, path := viewChildSession(t)

	if _, err := View(ViewOptions{ProjectDir: dir, Argument: id, RunID: "nope"}); err == nil {
		t.Fatal("View(--run nope) = nil, want an error")
	} else {
		for _, want := range []string{"nope", "coder-1", "recon-1", "critic-1", "coder-2"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("unknown-run error %q is missing %q", err, want)
			}
		}
	}

	// A duplicated run id lists every match with its turn position and names
	// the session view.
	dupDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dupID, _ := writeViewSession(t, dupDir, []sessions.Event{
		{Time: viewClock(), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "one", Turn: 2},
		{Time: viewClock(), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "done"},
		{Time: viewClock(), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "two", Turn: 7},
		{Time: viewClock(), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "done"},
	})
	if _, err := View(ViewOptions{ProjectDir: dupDir, Argument: dupID, RunID: "coder-1"}); err == nil {
		t.Fatal("View(ambiguous) = nil, want an error")
	} else {
		for _, want := range []string{"coder-1", "turn 2", "turn 7", "session view"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("ambiguous error %q is missing %q", err, want)
			}
		}
	}

	if _, err := View(ViewOptions{ProjectDir: dir, Argument: id, Runs: true, RunID: "coder-1"}); err == nil {
		t.Fatal("View(--runs --run) = nil, want an error")
	}

	// A .jsonl path resolves first, then the run selection applies.
	out, err := View(ViewOptions{ProjectDir: t.TempDir(), Argument: path, RunID: "coder-1"})
	if err != nil {
		t.Fatalf("View(path, --run) = %v", err)
	}
	if !strings.Contains(out, "# Child run coder-1") {
		t.Errorf("path run view = %q, want the run header", out)
	}
}

func TestViewChildRunNamesDamagedLines(t *testing.T) {
	dir, _, path := viewChildSession(t)
	data, err := os.ReadFile(path) //nolint:gosec // the path is the test's own temporary session log.
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(data), "\n", "\n{not json\n", 1)
	//nolint:gosec // the test writes back to its own temporary session log.
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := View(ViewOptions{ProjectDir: dir, Argument: path, RunID: "coder-1"})
	if err != nil {
		t.Fatalf("View(--run) = %v", err)
	}
	if !strings.Contains(out, "! unreadable record at line 2:") {
		t.Errorf("child view does not name the damaged line:\n%s", out)
	}
}

func TestViewChildRunPrintsModelFromOwnEvents(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	id, _ := writeViewSession(t, dir, []sessions.Event{
		{Time: viewClock(), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "work"},
		{Time: viewClock(), Kind: sessions.KindUsage, Subagent: "coder", RunID: "coder-1", PromptTokens: 1, Model: "routed-model"},
		{Time: viewClock(), Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "done"},
	})
	out, err := View(ViewOptions{ProjectDir: dir, Argument: id, RunID: "coder-1"})
	if err != nil {
		t.Fatalf("View(--run coder-1) = %v", err)
	}
	if !strings.Contains(out, "model routed-model") {
		t.Errorf("child view does not print the run's model:\n%s", out)
	}
}

func TestViewChildRunIsDeterministic(t *testing.T) {
	dir, id, _ := viewChildSession(t)
	first, err := View(ViewOptions{ProjectDir: dir, Argument: id, RunID: "coder-1"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := View(ViewOptions{ProjectDir: dir, Argument: id, RunID: "coder-1"})
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Error("two views of one child run are not byte-identical")
	}
}
