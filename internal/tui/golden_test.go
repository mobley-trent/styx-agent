package tui

import (
	"bufio"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/transcript"
)

// goldenUpdate rewrites the shared golden transcript:
// `go test ./internal/tui -update`.
var goldenUpdate = flag.Bool("update", false, "rewrite the transcript renderer golden file")

const (
	// transcriptFixture is a scrubbed, persisted session: the fixture both
	// front ends replay.
	transcriptFixture = "../testdata/transcripts/renderer.jsonl"
	// transcriptGolden is the one expected transcript the two front ends share.
	transcriptGolden = "../testdata/transcripts/renderer.txt"
	// transcriptWidth is the wrap width both front ends render at.
	transcriptWidth = 80
)

// readTranscriptFixture decodes the persisted session fixture in file order.
func readTranscriptFixture(t *testing.T) []sessions.Event {
	t.Helper()
	//nolint:gosec // the fixture path is a constant this test owns.
	f, err := os.Open(transcriptFixture)
	if err != nil {
		t.Fatalf("open fixture %s: %v", transcriptFixture, err)
	}
	defer f.Close()

	var events []sessions.Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev sessions.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("decode fixture line %q: %v", line, err)
		}
		events = append(events, ev)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read fixture %s: %v", transcriptFixture, err)
	}
	if len(events) == 0 {
		t.Fatalf("fixture %s holds no events", transcriptFixture)
	}
	return events
}

// TestOneTranscriptTwoFrontEnds covers docs/reports-and-viewer.md §7: one
// persisted event renders to the same lines whether the TUI prints it live or
// the plain writer replays it from the file. The golden file is the shared
// expected transcript, so a copy of the renderer cannot drift from the TUI.
func TestOneTranscriptTwoFrontEnds(t *testing.T) {
	events := readTranscriptFixture(t)

	// Front end one: the TUI, through its committed print seam. Styling is
	// stripped because the plain front end never emits it.
	h := newHarness(t)
	h.update(tea.WindowSizeMsg{Width: transcriptWidth, Height: 40})
	for _, ev := range events {
		h.update(EventMsg{Event: ev})
	}
	live := h.plainPrinted()

	// Front end two: the plain writer, with no live region and no ANSI.
	w := transcript.New(transcript.NewPlain())
	w.Width = transcriptWidth
	var replayed []string
	for _, ev := range events {
		w.Apply(ev)
		replayed = append(replayed, w.Commit()...)
	}
	plain := strings.Join(replayed, "\n")

	if live != plain {
		t.Errorf("the replayed transcript differs from the live one:\n--- live ---\n%s\n--- replayed ---\n%s", live, plain)
	}
	if strings.Contains(plain, "\x1b") {
		t.Errorf("the plain front end emitted an ANSI sequence:\n%q", plain)
	}

	got := plain + "\n"
	if *goldenUpdate {
		if err := os.WriteFile(transcriptGolden, []byte(got), 0o600); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	//nolint:gosec // the golden path is a constant this test owns.
	want, err := os.ReadFile(transcriptGolden)
	if err != nil {
		t.Fatalf("read golden %s: %v (regenerate with `go test ./internal/tui -update`)", transcriptGolden, err)
	}
	if got != string(want) {
		t.Errorf("the transcript does not match its golden file %s:\n--- got ---\n%s\n--- want ---\n%s", transcriptGolden, got, want)
	}
}
