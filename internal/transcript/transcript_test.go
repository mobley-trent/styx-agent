package transcript_test

import (
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/diff"
	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/transcript"
)

// writeEvents replays events through a writer and returns the committed lines.
func writeEvents(w *transcript.Writer, events ...sessions.Event) []string {
	var lines []string
	for _, ev := range events {
		w.Apply(ev)
		lines = append(lines, w.Commit()...)
	}
	return lines
}

// TestPlainEmitsNoStyling covers §7's injection rule: a pipe passes a plain
// style, so the replayed transcript carries no ANSI sequence to corrupt grep,
// diff, or a ticket paste.
func TestPlainEmitsNoStyling(t *testing.T) {
	w := transcript.New(transcript.NewPlain())
	w.Width = 80
	got := strings.Join(writeEvents(w,
		sessions.Event{Kind: sessions.KindUser, Text: "scan the host"},
		sessions.Event{Kind: sessions.KindAssistant, Reasoning: "Look at the ports.", Text: "Port 80 is open."},
		sessions.Event{Kind: sessions.KindToolCall, Tool: "read_file", Params: map[string]any{"path": "a"}, Verdict: "allow", Reason: "rule-match"},
		sessions.Event{Kind: sessions.KindToolResult, Tool: "read_file", Result: "ok"},
		sessions.Event{Kind: sessions.KindDiff, Diff: diff.File("a.txt", "one\n", "two\n")},
		sessions.Event{Kind: sessions.KindError, Failure: "turn interrupted"},
	), "\n")
	if got == "" {
		t.Fatal("the plain writer rendered nothing")
	}
	if strings.Contains(got, "\x1b") {
		t.Errorf("Plain emitted an ANSI sequence:\n%q", got)
	}
	for _, want := range []string{"> scan the host", "Port 80 is open.", "read_file", "a.txt (+1 -1)", "-one", "+two", "turn interrupted"} {
		if !strings.Contains(got, want) {
			t.Errorf("plain transcript is missing %q:\n%s", want, got)
		}
	}
}

// TestCancelledSubagentBlockClosesWithItsReason pins §6.3's rendering: a
// `cancel` event retires the run's block and prints it as cancelled with the
// reason, not as a still-live run or a completed one. The header status says
// cancelled, so the preview carries the reason alone, not a second "cancelled".
func TestCancelledSubagentBlockClosesWithItsReason(t *testing.T) {
	w := transcript.New(transcript.NewPlain())
	w.Width = 80
	writeEvents(w,
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Detail: "start", Text: "work"},
	)
	if w.Block("r1") == nil {
		t.Fatal("the started run has no live block")
	}

	committed := strings.Join(writeEvents(w, sessions.Event{
		Kind:     sessions.KindSubagent,
		Subagent: "coder",
		RunID:    "r1",
		Detail:   "cancel",
		Failure:  "engagement deactivated",
	}), "\n")

	for _, want := range []string{"subagent coder", "cancelled", "engagement deactivated"} {
		if !strings.Contains(committed, want) {
			t.Errorf("committed cancel block is missing %q:\n%s", want, committed)
		}
	}
	if !strings.Contains(committed, "· cancelled · engagement deactivated") {
		t.Errorf("the cancelled run's header does not say cancelled with the reason:\n%s", committed)
	}
	if strings.Contains(committed, "cancelled: engagement deactivated") {
		t.Errorf("the cancelled run's header or failure repeats cancelled:\n%s", committed)
	}
	if strings.Contains(committed, "· done ·") {
		t.Errorf("the cancelled run's header says done:\n%s", committed)
	}
	if w.Block("r1") != nil || len(w.Blocks()) != 0 {
		t.Error("the cancelled block stayed in the live region")
	}
}

// TestInterleavedRunsPrintWholeAtClose covers docs/child-runs.md §7: two
// concurrent runs whose events interleave in the file print each block whole
// at its closing event, in close order, and every child line prints once.
func TestInterleavedRunsPrintWholeAtClose(t *testing.T) {
	w := transcript.New(transcript.NewPlain())
	w.Width = 80
	committed := strings.Join(writeEvents(w,
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Detail: "start", Text: "first"},
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "recon", RunID: "r2", Detail: "start", Text: "second"},
		sessions.Event{Kind: sessions.KindToolResult, Subagent: "coder", RunID: "r1", Tool: "bash", Result: "r1-line"},
		sessions.Event{Kind: sessions.KindToolResult, Subagent: "recon", RunID: "r2", Tool: "bash", Result: "r2-line"},
		// r2 closes first even though r1 started first.
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "recon", RunID: "r2", Detail: "report", Text: "r2-report"},
		sessions.Event{Kind: sessions.KindToolResult, Subagent: "coder", RunID: "r1", Tool: "bash", Result: "r1-late"},
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Detail: "report", Text: "r1-report"},
	), "\n")
	for _, line := range []string{"r1-line", "r2-line", "r1-late"} {
		if got := strings.Count(committed, line); got != 1 {
			t.Errorf("line %q printed %d times, want once:\n%s", line, got, committed)
		}
	}
	// A report's text also appears in its block header preview; its body line
	// prints exactly once.
	for _, report := range []string{"r1-report", "r2-report"} {
		if got := strings.Count(committed, "\n      "+report); got != 1 {
			t.Errorf("report line %q body printed %d times, want once:\n%s", report, got, committed)
		}
	}
	r2Block := strings.Index(committed, "subagent recon · run r2")
	r1Block := strings.Index(committed, "subagent coder · run r1")
	r1Late := strings.Index(committed, "r1-late")
	if !(r2Block >= 0 && r2Block < r1Block && r1Block < r1Late) {
		t.Errorf("blocks are not printed whole at their closes:\n%s", committed)
	}
}

// TestOrphanCloseNamesMissingStart covers docs/child-runs.md §8: a closing
// bracket with no start prints as an attributed line with a one-line note.
func TestOrphanCloseNamesMissingStart(t *testing.T) {
	w := transcript.New(transcript.NewPlain())
	w.Width = 80
	committed := strings.Join(writeEvents(w, sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "recon", RunID: "r1", Detail: "report", Text: "orphan",
	}), "\n")
	if !strings.Contains(committed, "subagent recon · run r1") || !strings.Contains(committed, "start missing") {
		t.Errorf("orphan closing bracket = %q, want attributed line with start-missing note", committed)
	}
}

// TestDuplicateRunIDsBothPrint covers docs/child-runs.md §2.3, §8: two runs
// that share a duplicated run id both keep a block in the parent view.
func TestDuplicateRunIDsBothPrint(t *testing.T) {
	w := transcript.New(transcript.NewPlain())
	w.Width = 80
	committed := strings.Join(writeEvents(w,
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Detail: "start", Text: "first"},
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Detail: "report", Text: "first-report"},
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Detail: "start", Text: "second"},
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Detail: "report", Text: "second-report"},
	), "\n")
	for _, want := range []string{"first-report", "second-report"} {
		if !strings.Contains(committed, want) {
			t.Errorf("parent view is missing %q:\n%s", want, committed)
		}
	}
}

// TestSubagentBlocksFoldByRunID covers §7's folding rule: two runs of one role
// keep separate blocks, and the report lands in the block its run opened.
func TestSubagentBlocksFoldByRunID(t *testing.T) {
	w := transcript.New(transcript.NewPlain())
	w.Width = 80
	writeEvents(w,
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Detail: "start", Text: "first"},
		sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r2", Detail: "start", Text: "second"},
		sessions.Event{Kind: sessions.KindToolResult, Subagent: "coder", RunID: "r1", Tool: "read_file", Result: "first-output"},
		sessions.Event{Kind: sessions.KindToolResult, Subagent: "coder", RunID: "r2", Tool: "read_file", Result: "second-output"},
	)

	r1, r2 := w.Block("r1"), w.Block("r2")
	if r1 == nil || r2 == nil {
		t.Fatalf("blocks = %v, want one per run", w.Blocks())
	}
	if got := strings.Join(r1.Lines, "\n"); got != "first-output" {
		t.Errorf("run r1 transcript = %q, want only its own output", got)
	}
	if got := strings.Join(r2.Lines, "\n"); got != "second-output" {
		t.Errorf("run r2 transcript = %q, want only its own output", got)
	}

	committed := writeEvents(w, sessions.Event{Kind: sessions.KindSubagent, Subagent: "coder", RunID: "r1", Text: "first report"})
	if got := strings.Join(committed, "\n"); !strings.Contains(got, "first report") {
		t.Errorf("the report is missing from the committed block:\n%s", got)
	}
	if w.Block("r1") != nil {
		t.Error("the finished block stayed in the live region")
	}
	if w.Block("r2") == nil {
		t.Error("finishing run r1 retired run r2's block")
	}
}
