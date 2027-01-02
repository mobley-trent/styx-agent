package containerlayer

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// A start that fails on a context deadline (for example, a slow image pull)
// must not be cached: the next Start call retries the runtime.
func TestManagerStartRetriesRetryableErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"deadline", fmt.Errorf("pull image: %w", context.DeadlineExceeded)},
		{"canceled", fmt.Errorf("pull image: %w", context.Canceled)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			second := errors.New("second attempt failed")
			m := NewManager(ManagerOptions{
				RuntimeFactory: func() (Runtime, error) {
					calls++
					if calls == 1 {
						return nil, tc.err
					}
					return nil, second
				},
			})

			if _, err := m.Start(context.Background()); !errors.Is(err, tc.err) {
				t.Fatalf("first Start = %v, want %v", err, tc.err)
			}
			if _, err := m.Start(context.Background()); !errors.Is(err, second) {
				t.Fatalf("second Start = %v, want retry error %v", err, second)
			}
			if calls != 2 {
				t.Fatalf("runtime factory calls = %d, want 2", calls)
			}
		})
	}
}

// A start that fails for a real reason is still cached, so a broken runtime is
// reported once and not retried on every call.
func TestManagerStartCachesPermanentErrors(t *testing.T) {
	calls := 0
	broken := errors.New("broken runtime")
	m := NewManager(ManagerOptions{
		RuntimeFactory: func() (Runtime, error) {
			calls++
			return nil, broken
		},
	})

	for i := 0; i < 2; i++ {
		if _, err := m.Start(context.Background()); !errors.Is(err, broken) {
			t.Fatalf("Start %d = %v, want %v", i+1, err, broken)
		}
	}
	if calls != 1 {
		t.Fatalf("runtime factory calls = %d, want 1", calls)
	}
}
