package app

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

// TestGateTransitionCancelsLiveSubagentRuns pins §6.3 through the harness:
// returning to safe mode cancels a live run, its dispatch errors naming the
// transition, and the session log closes the run as cancelled.
func TestGateTransitionCancelsLiveSubagentRuns(t *testing.T) {
	dir := t.TempDir()
	var once sync.Once
	started := make(chan struct{})
	fake := fakemodel.New(
		fakemodel.WithTurns(
			// Main loop: dispatch a run that will be cancelled mid-turn.
			fakemodel.ToolCalls(fakemodel.Call("d1", "dispatch_subagent", `{"role":"coder","task":"work"}`)),
			// The subagent turn waits here until the gate transition cancels it;
			// the delay is what makes the fake take the sleeper seam.
			fakemodel.Turn{Text: []string{"never reported"}, Delay: time.Millisecond, Usage: &model.Usage{PromptTokens: 1}},
			// Main loop: finish once the dispatch returns its error.
			fakemodel.Text("all done"),
		),
		fakemodel.WithSleeper(func(ctx context.Context, _ time.Duration) error {
			once.Do(func() { close(started) })
			<-ctx.Done()
			return ctx.Err()
		}),
	)
	opts := buildOptions(t, dir, fake)
	opts.Engagement = engagementFixture
	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	done := make(chan error, 1)
	go func() { done <- h.Submit(context.Background(), "delegate") }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the subagent run never reached the model")
	}

	if _, err := h.command("mode", "safe"); err != nil {
		t.Fatalf("/mode safe = %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Submit() = %v, want the turn to complete", err)
	}

	var dispatchResult string
	for _, m := range h.Messages() {
		if m.Role == model.RoleTool && m.ToolCallID == "d1" {
			dispatchResult = m.Content
		}
	}
	if !strings.Contains(dispatchResult, "engagement deactivated") {
		t.Errorf("dispatch result = %q, want the transition named", dispatchResult)
	}

	events, err := h.sessions.Replay(dir, h.SessionID())
	if err != nil {
		t.Fatalf("Replay() = %v", err)
	}
	var cancelled, reported bool
	for _, ev := range events {
		if ev.Kind != sessions.KindSubagent {
			continue
		}
		switch ev.Detail {
		case "cancel":
			cancelled = true
			if !strings.Contains(ev.Failure, "engagement deactivated") {
				t.Errorf("cancel event failure = %q, want the transition named", ev.Failure)
			}
		case "report":
			reported = true
		}
	}
	if !cancelled || reported {
		t.Errorf("persisted run close = cancelled %v / reported %v, want a cancel and no report", cancelled, reported)
	}
}

// TestNonInteractiveDelegationFollowsTheMode pins ADR-0016 end to end: a
// non-interactive engagement run dispatches, and a non-interactive safe-mode
// run does not, because its prompt is a denial.
func TestNonInteractiveDelegationFollowsTheMode(t *testing.T) {
	tests := []struct {
		name       string
		engagement bool
		want       bool
	}{
		{name: "non-interactive safe mode does not dispatch", engagement: false, want: false},
		{name: "non-interactive engagement run dispatches", engagement: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fake := fakemodel.New(fakemodel.WithTurns(
				fakemodel.ToolCalls(fakemodel.Call("d1", "dispatch_subagent", `{"role":"coder","task":"work"}`)),
				fakemodel.Text("the report"),
				fakemodel.Text("all done"),
			))
			opts := buildOptions(t, dir, fake)
			opts.NonInteractive = true
			opts.Task = "delegate"
			if tt.engagement {
				opts.Engagement = engagementFixture
			}
			h, err := Build(context.Background(), opts)
			if err != nil {
				t.Fatalf("Build() = %v", err)
			}
			defer func() { _ = h.Close() }()

			if err := h.Submit(context.Background(), "delegate"); err != nil {
				t.Fatalf("Submit() = %v", err)
			}
			var dispatchResult string
			for _, m := range h.Messages() {
				if m.Role == model.RoleTool && m.ToolCallID == "d1" {
					dispatchResult = m.Content
				}
			}
			if got := dispatchResult == "the report"; got != tt.want {
				t.Errorf("dispatch ran = %v, want %v (result %q)", got, tt.want, dispatchResult)
			}
			// A run that never started leaves no subagent start in the log.
			events, err := h.sessions.Replay(dir, h.SessionID())
			if err != nil {
				t.Fatalf("Replay() = %v", err)
			}
			starts := 0
			for _, ev := range events {
				if ev.Kind == sessions.KindSubagent && ev.Detail == "start" {
					starts++
				}
			}
			wantStarts := 1
			if !tt.want {
				wantStarts = 0
			}
			if starts != wantStarts {
				t.Errorf("subagent starts = %d, want %d", starts, wantStarts)
			}
		})
	}
}
