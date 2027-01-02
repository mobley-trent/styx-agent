package containerlayer

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureHistoryFiltersNewestFirstAndBounds(t *testing.T) {
	capture, err := OpenCapture(CaptureOptions{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("OpenCapture() = %v", err)
	}
	defer func() { _ = capture.Close() }()

	writes := []Exchange{
		{Method: http.MethodGet, URL: "https://10.0.0.5/api/one", Host: "10.0.0.5"},
		{Method: http.MethodPost, URL: "https://10.0.0.5/api/two", Host: "10.0.0.5"},
		{Method: http.MethodGet, URL: "https://10.0.0.5/api/three?token=secret", Host: "10.0.0.5"},
		{Method: http.MethodGet, URL: "https://10.0.0.6/api/four", Host: "10.0.0.6"},
	}
	ids := make([]string, len(writes))
	for i, ex := range writes {
		receipt, err := capture.Write(ex)
		if err != nil {
			t.Fatalf("Write(%d) = %v", i, err)
		}
		ids[i] = receipt.ID
	}

	all := capture.History("", 0)
	if len(all) != 4 {
		t.Fatalf("History(empty) = %d exchanges, want all 4", len(all))
	}
	if all[0].ID != ids[3] || all[3].ID != ids[0] {
		t.Errorf("History(empty) order = %s..%s, want newest %s first", all[0].ID, all[3].ID, ids[3])
	}

	matches := capture.History("GET 10.0.0.5 /api/*", 0)
	if len(matches) != 2 {
		t.Fatalf("History(glob) = %d exchanges, want 2", len(matches))
	}
	if matches[0].ID != ids[2] || matches[1].ID != ids[0] {
		t.Errorf("History(glob) ids = %s, %s; want newest %s then %s", matches[0].ID, matches[1].ID, ids[2], ids[0])
	}
	if !strings.Contains(matches[0].URL, "token=%5Bredacted%5D") || strings.Contains(matches[0].URL, "secret") {
		t.Errorf("History() model view URL = %q, want the token redacted", matches[0].URL)
	}
	// The bytes on disk stay real, which is what keeps replay authenticating.
	data, err := os.ReadFile(filepath.Join(capture.Dir(), "capture-1.jsonl"))
	if err != nil {
		t.Fatalf("read capture: %v", err)
	}
	if !strings.Contains(string(data), "token=secret") {
		t.Error("capture on disk lost the real query value")
	}

	bounded := capture.History("GET 10.0.0.5 /api/*", 1)
	if len(bounded) != 1 || bounded[0].ID != ids[2] {
		t.Errorf("History(limit 1) = %+v, want just the newest match", bounded)
	}
}

func TestManagerReplayBeforeStartIsNamedAndStartsNothing(t *testing.T) {
	m := NewManager(ManagerOptions{})
	_, err := m.Replay(context.Background(), ReplayRequest{ID: "ex-1"})
	if !errors.Is(err, ErrProxyNotStarted) {
		t.Fatalf("Replay(before start) = %v, want ErrProxyNotStarted", err)
	}
	if !strings.Contains(err.Error(), "has not started") {
		t.Errorf("error = %v, want it to say the proxy has not started", err)
	}
	if m.session != nil {
		t.Error("Replay started a session")
	}
}
