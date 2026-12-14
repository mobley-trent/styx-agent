package app

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

// briefFakes routes each dispatched run to its own scripted fake model by the
// brief it was handed, so several runs can be held live at once without racing
// for one shared script. The main loop keeps its own fake.
type briefFakes struct {
	byBrief map[string]*fakemodel.Fake
	main    *fakemodel.Fake
}

func (r briefFakes) StreamTurn(ctx context.Context, req model.ModelRequest) (<-chan model.StreamEvent, error) {
	// Message 0 is the system prompt; message 1 is the task brief, which stays
	// first in the run's history for every later turn.
	brief := ""
	if len(req.Messages) > 1 {
		brief = req.Messages[1].Content
	}
	for want, fake := range r.byBrief {
		if strings.Contains(brief, want) {
			return fake.StreamTurn(ctx, req)
		}
	}
	return r.main.StreamTurn(ctx, req)
}

// waitRuns blocks until the harness status line reports want, so a poll never
// reads a half-registered dispatch.
func waitRuns(t *testing.T, h *Harness, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := h.Status(false).Runs; got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("status runs = %q, want %q", h.Status(false).Runs, want)
}

// TestStatusRunsCounter pins docs/specialist-subagents.md §5.3 through the
// harness: the status line counts live runs against the cap, and names the
// dispatches waiting behind it. This covers the app wiring, not just the
// limiter's count and the TUI's rendering.
func TestStatusRunsCounter(t *testing.T) {
	t.Run("three running", func(t *testing.T) {
		h := buildHeldFanOut(t, 3)
		waitRuns(t, h, "runs 3/4")
	})

	t.Run("one queued at the cap", func(t *testing.T) {
		h := buildHeldFanOut(t, 5)
		// Four slots are taken; the fifth dispatch waits, so the bar says so.
		waitRuns(t, h, "runs 4/4 (1 queued)")
	})
}

// buildHeldFanOut builds a harness whose main turn dispatches count runs, each
// held inside its first model turn until the test releases it. The harness is
// closed at test end, which releases every run.
func buildHeldFanOut(t *testing.T, count int) *Harness {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, ".styx/config.yaml", "permissions:\n  rules:\n    - tool: dispatch_subagent\n      action: allow\n")

	release := make(chan struct{})
	sleeper := func(ctx context.Context, _ time.Duration) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	blocked := fakemodel.New(
		fakemodel.WithSleeper(sleeper),
		fakemodel.WithRepeatLast(true),
		fakemodel.WithTurns(fakemodel.Turn{Text: []string{"holding"}, Delay: time.Millisecond}),
	)

	calls := make([]model.ToolCall, 0, count)
	briefs := make(map[string]*fakemodel.Fake, count)
	for i := 0; i < count; i++ {
		brief := fmt.Sprintf("hold run %d", i)
		briefs[brief] = blocked
		calls = append(calls, fakemodel.Call(fmt.Sprintf("d%d", i), "dispatch_subagent",
			fmt.Sprintf(`{"role":"recon","task":%q}`, brief)))
	}
	main := fakemodel.New(fakemodel.WithTurns(fakemodel.ToolCalls(calls...), fakemodel.Text("done")))

	h, err := Build(context.Background(), buildOptions(t, dir, briefFakes{byBrief: briefs, main: main}))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}

	// No UI is attached; the emitted events only need to not block the loop.
	h.setUI(func(sessions.Event) {})

	// The turn holds until the runs are released, so it runs off the test's
	// goroutine; the test reads the status line while it is in flight.
	done := make(chan error, 1)
	go func() { done <- h.Submit(context.Background(), "fan out and hold") }()
	t.Cleanup(func() {
		close(release)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Submit() = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the fan-out turn never finished after release")
		}
		_ = h.Close()
	})
	return h
}
