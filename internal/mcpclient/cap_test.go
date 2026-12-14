package mcpclient

import (
	"errors"
	"testing"
)

// stubCap answers the manager's truncation question with a fixed state.
type stubCap struct {
	limit int
	cut   bool
}

func (s stubCap) AuthError(string) error        { return nil }
func (s stubCap) Truncation(string) (int, bool) { return s.limit, s.cut }
func (s stubCap) ResetTruncation(string)        {}

// TestTruncationRecognisesBothCapFailures pins §3: a cut body is recorded by the
// body cap, and the SDK's per-event cap names itself in its error, so the tool
// result states the cap in both cases. Any other failure is not a cap.
func TestTruncationRecognisesBothCapFailures(t *testing.T) {
	m := New()
	m.remote = stubCap{limit: 4096}

	if limit, cut := m.truncation("vendor", nil); cut || limit != 0 {
		t.Errorf("truncation(no cut) = %d/%v, want 0/false", limit, cut)
	}
	if limit, cut := m.truncation("vendor", errors.New("connection refused")); cut || limit != 0 {
		t.Errorf("truncation(other error) = %d/%v, want 0/false", limit, cut)
	}

	eventErr := errors.New(`calling "tools/call": malformed event: SSE event exceeded 4096 bytes without terminating`)
	limit, cut := m.truncation("vendor", eventErr)
	if !cut || limit != 4096 {
		t.Errorf("truncation(event cap) = %d/%v, want 4096/true", limit, cut)
	}

	m.remote = stubCap{limit: 8192, cut: true}
	limit, cut = m.truncation("vendor", errors.New("unexpected EOF"))
	if !cut || limit != 8192 {
		t.Errorf("truncation(body cap) = %d/%v, want 8192/true", limit, cut)
	}
}
