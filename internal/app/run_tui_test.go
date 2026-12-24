package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/tui"
)

// The TUI's Escape key aborts the in-flight turn through turnRunner: the turn
// runs under its own cancelable context, and interrupting it must never take
// down the program's context or leak into the next turn
// (docs/tui-parity.md §5).

func TestTUIConfigWiresBrowserOpener(t *testing.T) {
	previous := openURL
	t.Cleanup(func() { openURL = previous })
	var opened string
	openURL = func(raw string) error {
		opened = raw
		return nil
	}

	h := &Harness{}
	cfg := h.tuiConfig(&turnRunner{}, func(string) {})
	if cfg.OpenBrowser == nil {
		t.Fatal("tui.Config.OpenBrowser is nil; pressing o on the authorization card would do nothing")
	}
	const authURL = "https://auth.vendor.example/authorize?state=abc"
	if err := cfg.OpenBrowser(authURL); err != nil {
		t.Fatalf("OpenBrowser() = %v", err)
	}
	if opened != authURL {
		t.Errorf("OpenBrowser received %q, want %q", opened, authURL)
	}
}

func TestTurnRunnerRunsOneTurnAtATime(t *testing.T) {
	turns := &turnRunner{}
	release := make(chan struct{})
	started := make(chan struct{})

	if !turns.run(context.Background(), func(context.Context) {
		close(started)
		<-release
	}) {
		t.Fatal("first run was refused, want it to start")
	}
	<-started

	// The loop is not reentrant: a second turn while one is in flight is
	// dropped rather than queued.
	if turns.run(context.Background(), func(context.Context) {}) {
		t.Error("second run was accepted while a turn was in flight")
	}
	if !turns.active() {
		t.Error("active() = false while a turn is in flight")
	}

	close(release)
	waitIdle(t, turns)
	if !turns.run(context.Background(), func(context.Context) {}) {
		t.Error("run was refused after the previous turn finished")
	}
	waitIdle(t, turns)
}

func TestTurnRunnerInterruptCancelsTheInFlightTurn(t *testing.T) {
	idle := make(chan struct{})
	turns := &turnRunner{onIdle: func() { close(idle) }}
	canceled := make(chan struct{})
	started := make(chan struct{})

	turns.run(context.Background(), func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		if err := ctx.Err(); !errors.Is(err, context.Canceled) {
			t.Errorf("turn context err = %v, want context.Canceled", err)
		}
		close(canceled)
	})
	<-started

	turns.interrupt()

	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("interrupt did not cancel the in-flight turn")
	}
	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		t.Fatal("the turn never reported itself idle again")
	}
	if turns.active() {
		t.Error("active() = true after the interrupted turn ended")
	}
	// Interrupting again is harmless: the finished turn's cancel func is gone.
	turns.interrupt()
}

// A turn's context is a child of the program's, so interrupting one turn leaves
// the program's context — and the next turn — alive.
func TestTurnRunnerInterruptLeavesTheProgramContextAlive(t *testing.T) {
	program, cancelProgram := context.WithCancel(context.Background())
	defer cancelProgram()

	turns := &turnRunner{}
	started := make(chan struct{})
	done := make(chan error, 1)
	turns.run(program, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		done <- ctx.Err()
	})
	<-started
	turns.interrupt()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("interrupted turn err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interrupt did not cancel the in-flight turn")
	}
	waitIdle(t, turns)
	if program.Err() != nil {
		t.Errorf("program context err = %v, want it untouched by an interrupt", program.Err())
	}
}

// An interrupt that arrives while nothing is running is a no-op: it must not
// cancel a turn that has not started yet.
func TestTurnRunnerInterruptWhileIdleIsNoop(t *testing.T) {
	turns := &turnRunner{}
	turns.interrupt()

	ran := make(chan struct{})
	turns.run(context.Background(), func(ctx context.Context) {
		close(ran)
		if ctx.Err() != nil {
			t.Errorf("turn context err = %v, want a live context", ctx.Err())
		}
	})
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the turn did not run")
	}
	waitIdle(t, turns)
}

// A slash command runs on the program's own update loop, and /mode safe emits
// session events. The program's message channel is unbuffered, so an emit that
// sent directly would wait for the loop it is blocking — a mode switch froze
// the TUI this way. The sink here stands in for program.Send: it is not read
// until the test opens the gate, exactly like a loop busy with a command.
func TestEventPumpKeepsEmitsOffTheReadLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	release := make(chan struct{})
	received := make(chan sessions.Event, 4)
	emit := pumpMessages(ctx, func(ev sessions.Event) {
		<-release
		received <- ev
	})

	emitted := make(chan struct{})
	go func() {
		emit(sessions.Event{Kind: sessions.KindEngagement, Engagement: "first"})
		emit(sessions.Event{Kind: sessions.KindEngagement, Engagement: "second"})
		close(emitted)
	}()

	select {
	case <-emitted:
	case <-time.After(5 * time.Second):
		t.Fatal("emit blocked while the read loop was busy: a slash command that emits would freeze the TUI")
	}

	// The loop is free again: both events arrive, in the order they were
	// emitted, so ordering is not traded for not blocking.
	close(release)
	for _, want := range []string{"first", "second"} {
		select {
		case ev := <-received:
			if ev.Kind != sessions.KindEngagement || ev.Engagement != want {
				t.Errorf("received %v %q, want engagement %q in order", ev.Kind, ev.Engagement, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the pump never delivered %q", want)
		}
	}
}

// The permission prompt path has the same hazard: a tool call asks for
// approval while the UI is busy running a slash command, and the turn must not
// wait for a card the loop cannot read yet.
func TestPromptPumpKeepsSendOffTheReadLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	release := make(chan struct{})
	received := make(chan tui.PromptMsg, 2)
	prompt := pumpMessages(ctx, func(msg tui.PromptMsg) {
		<-release
		received <- msg
	})

	sent := make(chan struct{})
	go func() {
		prompt(tui.PromptMsg{Prompt: tui.Prompt{Tool: "bash"}})
		close(sent)
	}()

	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("a permission prompt blocked while the read loop was busy: the turn would wait on the UI")
	}

	close(release)
	select {
	case msg := <-received:
		if msg.Prompt.Tool != "bash" {
			t.Errorf("received a prompt for %q, want %q", msg.Prompt.Tool, "bash")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the permission prompt never reached the UI")
	}
}

// waitIdle blocks until the runner reports no turn in flight.
func waitIdle(t *testing.T, turns *turnRunner) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for turns.active() {
		if time.Now().After(deadline) {
			t.Fatal("runner never became idle")
		}
		time.Sleep(time.Millisecond)
	}
}
