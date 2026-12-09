package subagent

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/agent"
	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

// eventLog collects emitted session events from concurrent runs.
type eventLog struct {
	mu     sync.Mutex
	events []sessions.Event
}

func (l *eventLog) emit(ev sessions.Event) {
	l.mu.Lock()
	l.events = append(l.events, ev)
	l.mu.Unlock()
}

func (l *eventLog) snapshot() []sessions.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]sessions.Event(nil), l.events...)
}

// unbudgetedSpend reports no spend against a wide ceiling: the budget seam is
// installed but never stops a run, so the cap must hold for its own reason.
type unbudgetedSpend struct{}

func (unbudgetedSpend) Spend() (float64, float64) { return 0, 100 }

// runGate is a model-turn gate: it records how many runs are inside a turn at
// once, and holds each one until the test hands it a token.
type runGate struct {
	mu      sync.Mutex
	active  int
	peak    int
	entered chan struct{}
	tokens  chan struct{}
}

func newRunGate() *runGate {
	return &runGate{entered: make(chan struct{}, 16), tokens: make(chan struct{})}
}

func (g *runGate) sleep(context.Context, time.Duration) error {
	g.mu.Lock()
	g.active++
	if g.active > g.peak {
		g.peak = g.active
	}
	g.mu.Unlock()
	g.entered <- struct{}{}
	<-g.tokens
	g.mu.Lock()
	g.active--
	g.mu.Unlock()
	return nil
}

func (g *runGate) peakActive() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.peak
}

// waitEntered blocks until n runs have entered a model turn.
func (g *runGate) waitEntered(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-g.entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for run %d to enter a model turn", i+1)
		}
	}
}

// TestRunnerCapsConcurrentRuns pins §5.1: eight dispatches in one turn never
// exceed four running, all eight report, none fails, and the queue drains. The
// cap is independent of the budget cap, so it holds with one installed too.
func TestRunnerCapsConcurrentRuns(t *testing.T) {
	tests := []struct {
		name    string
		options []agent.LoopOption
	}{
		{name: "without a budget cap"},
		{name: "with a budget cap", options: []agent.LoopOption{agent.WithBudget(unbudgetedSpend{})}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gate := newRunGate()
			fake := fakemodel.New(
				fakemodel.WithRepeatLast(true),
				fakemodel.WithSleeper(gate.sleep),
				fakemodel.WithTurns(fakemodel.Turn{Text: []string{"done"}, Delay: time.Millisecond, Usage: &model.Usage{PromptTokens: 1}}),
			)
			var events eventLog
			runner := New(Config{
				Client:   fake,
				Registry: fullRegistry(t, nil),
				Engine:   safeEngine(t),
				Audit:    audit.NewWriter(&bytes.Buffer{}),
				Options:  tt.options,
				Emit:     events.emit,
			})
			if DefaultMaxConcurrentRuns != 4 {
				t.Fatalf("DefaultMaxConcurrentRuns = %d, want 4", DefaultMaxConcurrentRuns)
			}

			const dispatches = 8
			reports := make([]string, dispatches)
			errs := make([]error, dispatches)
			var wg sync.WaitGroup
			for i := 0; i < dispatches; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					reports[i], errs[i] = runner.Dispatch(context.Background(), agent.DispatchRequest{Role: "coder", Task: "work"})
				}(i)
			}

			// Four runs hold their turns; a fifth would only be inside one if
			// the cap were breached.
			gate.waitEntered(t, DefaultMaxConcurrentRuns)
			select {
			case <-gate.entered:
				t.Fatal("a fifth run entered a model turn while four were running")
			case <-time.After(100 * time.Millisecond):
			}

			// Release the four, then the four queued behind them.
			for i := 0; i < dispatches; i++ {
				gate.tokens <- struct{}{}
			}
			wg.Wait()

			if peak := gate.peakActive(); peak != DefaultMaxConcurrentRuns {
				t.Errorf("peak concurrent runs = %d, want %d", peak, DefaultMaxConcurrentRuns)
			}
			for i := range reports {
				if errs[i] != nil {
					t.Errorf("dispatch %d = %v, want every fan-out member to report", i, errs[i])
				}
				if reports[i] != "done" {
					t.Errorf("dispatch %d report = %q, want the run's answer", i, reports[i])
				}
			}

			reportsSeen := 0
			for _, ev := range events.snapshot() {
				if ev.Kind == sessions.KindSubagent && ev.Detail == DetailReport {
					reportsSeen++
				}
			}
			if reportsSeen != dispatches {
				t.Errorf("report events = %d, want %d", reportsSeen, dispatches)
			}
		})
	}
}

// TestRunnerConfigOverridesTheCap pins the Config field: a caller can raise or
// lower the cap, and zero keeps the default.
func TestRunnerConfigOverridesTheCap(t *testing.T) {
	gate := newRunGate()
	fake := fakemodel.New(
		fakemodel.WithRepeatLast(true),
		fakemodel.WithSleeper(gate.sleep),
		fakemodel.WithTurns(fakemodel.Turn{Text: []string{"done"}, Delay: time.Millisecond}),
	)
	runner := New(Config{
		Client:            fake,
		Registry:          fullRegistry(t, nil),
		Engine:            safeEngine(t),
		Audit:             audit.NewWriter(&bytes.Buffer{}),
		MaxConcurrentRuns: 2,
	})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := runner.Dispatch(context.Background(), agent.DispatchRequest{Role: "coder", Task: "work"}); err != nil {
				t.Errorf("Dispatch() = %v", err)
			}
		}()
	}
	gate.waitEntered(t, 2)
	select {
	case <-gate.entered:
		t.Fatal("a third run entered a model turn under a cap of two")
	case <-time.After(100 * time.Millisecond):
	}
	for i := 0; i < 4; i++ {
		gate.tokens <- struct{}{}
	}
	wg.Wait()
	if peak := gate.peakActive(); peak != 2 {
		t.Errorf("peak concurrent runs = %d, want 2", peak)
	}
}

// TestQueuedDispatchAbortsWithItsTurn pins §5.1's cancellation clause: a
// dispatch waiting on the cap returns its turn's abort and never starts a run
// nobody is waiting for.
func TestQueuedDispatchAbortsWithItsTurn(t *testing.T) {
	release := make(chan struct{})
	fake := fakemodel.New(
		fakemodel.WithTurns(
			fakemodel.Turn{Text: []string{"first"}, Delay: time.Millisecond},
			fakemodel.Text("second"),
		),
		fakemodel.WithSleeper(func(context.Context, time.Duration) error {
			<-release
			return nil
		}),
	)
	var events eventLog
	runner := New(Config{
		Client:            fake,
		Registry:          fullRegistry(t, nil),
		Engine:            safeEngine(t),
		Audit:             audit.NewWriter(&bytes.Buffer{}),
		Emit:              events.emit,
		MaxConcurrentRuns: 1,
	})

	firstDone := make(chan error, 1)
	go func() {
		_, err := runner.Dispatch(context.Background(), agent.DispatchRequest{Role: "coder", Task: "first"})
		firstDone <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(events.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	// The second dispatch queues behind the cap; aborting its turn must return
	// that abort rather than starting the run.
	ctx, cancel := context.WithCancel(context.Background())
	secondDone := make(chan error, 1)
	go func() {
		_, err := runner.Dispatch(ctx, agent.DispatchRequest{Role: "coder", Task: "second"})
		secondDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()

	if err := <-secondDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("queued Dispatch() = %v, want the turn's context.Canceled", err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first Dispatch() = %v, want nil", err)
	}
	if got := fake.Calls(); got != 1 {
		t.Errorf("model calls = %d, want the queued run never started", got)
	}
	starts := 0
	for _, ev := range events.snapshot() {
		if ev.Detail == DetailStart {
			starts++
		}
	}
	if starts != 1 {
		t.Errorf("start events = %d, want only the running dispatch", starts)
	}
}

// TestGateTransitionCancelsLiveRuns pins §6.3: a transition cancels a live
// run, closes it with a cancel event naming the transition, and errors the
// dispatch.
func TestGateTransitionCancelsLiveRuns(t *testing.T) {
	var once sync.Once
	started := make(chan struct{})
	fake := fakemodel.New(
		fakemodel.WithTurns(fakemodel.Turn{Text: []string{"never reported"}, Delay: time.Millisecond}),
		fakemodel.WithSleeper(func(ctx context.Context, _ time.Duration) error {
			once.Do(func() { close(started) })
			<-ctx.Done()
			return ctx.Err()
		}),
	)
	var events eventLog
	runner := New(Config{
		Client:   fake,
		Registry: fullRegistry(t, nil),
		Engine:   engagementEngine(t),
		Audit:    audit.NewWriter(&bytes.Buffer{}),
		Emit:     events.emit,
		ExploitAllowed: func() bool {
			return true
		},
		Engagement: func() *agent.EngagementContext {
			return &agent.EngagementContext{Name: "acme-q4-redteam", ExploitAllowed: true}
		},
	})

	done := make(chan error, 1)
	go func() {
		_, err := runner.Dispatch(context.Background(), agent.DispatchRequest{Role: "webapp", Task: "test"})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the run never reached the model")
	}
	runner.CancelAll("engagement deactivated")

	err := <-done
	if err == nil || !strings.Contains(err.Error(), "engagement deactivated") {
		t.Fatalf("Dispatch() = %v, want an error naming the transition", err)
	}
	var cancels, reports, failures int
	for _, ev := range events.snapshot() {
		switch ev.Detail {
		case DetailCancel:
			cancels++
			if !strings.Contains(ev.Failure, "engagement deactivated") {
				t.Errorf("cancel event failure = %q, want the transition named", ev.Failure)
			}
		case DetailReport:
			reports++
		case DetailError:
			failures++
		}
	}
	if cancels != 1 || reports != 0 || failures != 0 {
		t.Errorf("closing events = %d cancel / %d report / %d error, want one cancel only", cancels, reports, failures)
	}
}
