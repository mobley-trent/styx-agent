package subagent

import (
	"context"
	"testing"
	"time"
)

// waitQueued blocks until n runs wait on the limiter.
func waitQueued(t *testing.T, l *runLimiter, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		got := len(l.waiters)
		l.mu.Unlock()
		if got == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("limiter never reached %d queued runs", n)
}

// TestLimiterStatsCountsRunningAndQueued pins the status bar's run counter
// source (§5.3): the slots held, and the dispatches waiting behind the cap.
func TestLimiterStatsCountsRunningAndQueued(t *testing.T) {
	l := newRunLimiter(2)
	if running, queued := l.stats(); running != 0 || queued != 0 {
		t.Fatalf("stats() = %d running, %d queued; want 0, 0", running, queued)
	}

	for i := 0; i < 2; i++ {
		if err := l.acquire(context.Background()); err != nil {
			t.Fatalf("acquire() = %v", err)
		}
	}

	done := make(chan struct{})
	go func() {
		if err := l.acquire(context.Background()); err != nil {
			t.Errorf("queued acquire() = %v", err)
		}
		close(done)
	}()
	waitQueued(t, l, 1)
	if running, queued := l.stats(); running != 2 || queued != 1 {
		t.Errorf("stats() = %d running, %d queued; want 2, 1", running, queued)
	}

	// A release hands the slot to the waiter: still two running, none queued.
	l.release()
	<-done
	if running, queued := l.stats(); running != 2 || queued != 0 {
		t.Errorf("after hand-off stats() = %d running, %d queued; want 2, 0", running, queued)
	}

	l.release()
	l.release()
	if running, queued := l.stats(); running != 0 || queued != 0 {
		t.Errorf("after release stats() = %d running, %d queued; want 0, 0", running, queued)
	}
}

// TestRunLimiterServesWaitersInOrder pins §5.1's first-in first-out queue: a
// fan-out wider than the cap drains in the order it queued.
func TestRunLimiterServesWaitersInOrder(t *testing.T) {
	l := newRunLimiter(1)
	if err := l.acquire(context.Background()); err != nil {
		t.Fatalf("acquire() = %v", err)
	}

	order := make(chan int, 3)
	for i := 0; i < 3; i++ {
		go func(i int) {
			if err := l.acquire(context.Background()); err != nil {
				return
			}
			order <- i
		}(i)
		waitQueued(t, l, i+1)
	}

	for want := 0; want < 3; want++ {
		l.release()
		select {
		case got := <-order:
			if got != want {
				t.Fatalf("slot %d went to waiter %d, want %d", want, got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("waiter %d never acquired a slot", want)
		}
	}
}
