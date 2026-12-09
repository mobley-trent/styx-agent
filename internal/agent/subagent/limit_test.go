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
