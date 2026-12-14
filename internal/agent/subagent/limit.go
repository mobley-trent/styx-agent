package subagent

import (
	"context"
	"sync"
)

// runLimiter is the concurrent-run cap (docs/specialist-subagents.md §5.1): a
// counting semaphore whose waiters are served first in first out, so a fan-out
// wider than the cap completes in waves in dispatch order. A waiter honours
// context cancellation, so an aborted turn never starts a run nobody awaits.
type runLimiter struct {
	mu      sync.Mutex
	slots   int
	free    int
	waiters []chan struct{}
}

// newRunLimiter builds a limiter with slots concurrent runs.
func newRunLimiter(slots int) *runLimiter {
	if slots < 1 {
		slots = 1
	}
	return &runLimiter{slots: slots, free: slots}
}

// stats reports how many runs hold a slot and how many wait behind the cap,
// for the status bar's run counter (docs/specialist-subagents.md §5.3).
func (l *runLimiter) stats() (running, queued int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.slots - l.free, len(l.waiters)
}

// acquire takes a slot, blocking while the cap is spent, or returns ctx's
// error when the wait is cancelled.
func (l *runLimiter) acquire(ctx context.Context) error {
	l.mu.Lock()
	if l.free > 0 && len(l.waiters) == 0 {
		l.free--
		l.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	l.waiters = append(l.waiters, ch)
	l.mu.Unlock()

	select {
	case <-ch:
		// The slot was handed to us by release or by a cancelled waiter ahead
		// of us in the queue.
		return nil
	case <-ctx.Done():
		l.mu.Lock()
		if l.remove(ch) {
			l.mu.Unlock()
			return ctx.Err()
		}
		// A hand-off raced the cancel and the slot is already ours: pass it to
		// the next waiter rather than leaking it.
		l.handOff()
		l.mu.Unlock()
		return ctx.Err()
	}
}

// release returns a slot, waking the longest-waiting run or freeing the slot
// when no run waits.
func (l *runLimiter) release() {
	l.mu.Lock()
	l.handOff()
	l.mu.Unlock()
}

// handOff gives the slot to the next waiter, or frees it. The caller holds mu.
func (l *runLimiter) handOff() {
	for len(l.waiters) > 0 {
		ch := l.waiters[0]
		l.waiters = l.waiters[1:]
		close(ch)
		return
	}
	l.free++
}

// remove takes a waiting run out of the queue, reporting whether it was still
// queued. The caller holds mu.
func (l *runLimiter) remove(ch chan struct{}) bool {
	for i, w := range l.waiters {
		if w == ch {
			l.waiters = append(l.waiters[:i], l.waiters[i+1:]...)
			return true
		}
	}
	return false
}
