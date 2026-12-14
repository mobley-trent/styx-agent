package mcpclient_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mobley-trent/styx-agent/internal/mcpclient"
)

// remoteServer is a configured remote entry pointing at a test server, with the
// §2 limits small enough that a hanging test fails instead of waiting.
func remoteServer(url string) mcpclient.Server {
	return mcpclient.Server{
		Name:             "vendor",
		URL:              url,
		Timeout:          5 * time.Second,
		ConnectTimeout:   5 * time.Second,
		MaxResponseBytes: 1 << 20,
		MaxRetries:       1,
	}
}

// eventRecorder collects lifecycle events under a mutex, because a lifecycle
// callback can arrive from the connection's goroutines.
type eventRecorder struct {
	mu     sync.Mutex
	events []mcpclient.Event
}

func (r *eventRecorder) emit(ev mcpclient.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *eventRecorder) hasDetail(substr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ev := range r.events {
		if strings.Contains(ev.Detail, substr) {
			return true
		}
	}
	return false
}

// waitFor polls until check reports true, so an asynchronous lifecycle event is
// asserted without a fixed sleep.
func waitFor(t *testing.T, check func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func TestHTTPConnectorDiscoversAndCalls(t *testing.T) {
	f := scanServer()
	httpServer := httptest.NewServer(f.Handler())
	defer httpServer.Close()

	rec := &eventRecorder{}
	m := mcpclient.New(mcpclient.WithEmitter(rec.emit))
	m.Start(context.Background(), []mcpclient.Server{remoteServer(httpServer.URL)})
	defer func() { _ = m.Close() }()

	if got := len(m.Tools()); got != 3 {
		t.Fatalf("tools = %d, want 3 from the remote server", got)
	}
	statuses := m.Statuses()
	if len(statuses) != 1 || statuses[0].Status != mcpclient.StatusReady {
		t.Fatalf("statuses = %+v, want one ready remote server", statuses)
	}

	got, err := m.Call(context.Background(), "vendor", "scan", map[string]any{"target": "10.0.0.5"})
	if err != nil {
		t.Fatalf("Call() = %v, want nil", err)
	}
	if got != "scan of 10.0.0.5 complete" {
		t.Errorf("Call() = %q, want the server's result", got)
	}
}

func TestHTTPConnectorUnauthorizedAtConnectIsAuthRequired(t *testing.T) {
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer httpServer.Close()

	rec := &eventRecorder{}
	m := mcpclient.New(mcpclient.WithEmitter(rec.emit))
	m.Start(context.Background(), []mcpclient.Server{remoteServer(httpServer.URL)})

	statuses := m.Statuses()
	if len(statuses) != 1 || statuses[0].Status != mcpclient.StatusAuthRequired {
		t.Fatalf("statuses = %+v, want auth_required", statuses)
	}
	if !strings.Contains(statuses[0].Detail, "styx mcp auth vendor") {
		t.Errorf("detail = %q, want the command that fixes it", statuses[0].Detail)
	}
	if len(m.Tools()) != 0 {
		t.Errorf("tools = %d, want none from an un-authorized server", len(m.Tools()))
	}
	if !rec.hasDetail("401") {
		t.Error("no lifecycle note named the HTTP 401")
	}

	// A call on the server names the fix instead of retrying forever.
	if _, err := m.Call(context.Background(), "vendor", "scan", nil); err == nil {
		t.Fatal("Call(un-authorized) = nil error, want a tool error naming the fix")
	}
}

func TestHTTPConnectorUnauthorizedAtDiscoveryIsAuthRequired(t *testing.T) {
	f := scanServer()
	inner := f.Handler()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		if bytes.Contains(body, []byte(`"tools/list"`)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		inner.ServeHTTP(w, r)
	}))
	defer httpServer.Close()

	m := mcpclient.New()
	m.Start(context.Background(), []mcpclient.Server{remoteServer(httpServer.URL)})

	statuses := m.Statuses()
	if len(statuses) != 1 || statuses[0].Status != mcpclient.StatusAuthRequired {
		t.Fatalf("statuses = %+v, want auth_required after a refused discovery", statuses)
	}
	if !strings.Contains(statuses[0].Detail, "403") {
		t.Errorf("detail = %q, want the refused status", statuses[0].Detail)
	}
}

// TestHTTPConnectorSendsBearerTokenFromEnv covers §2, §6: token_env names the
// variable, the token is read at connect time, and it never comes from config.
func TestHTTPConnectorSendsBearerTokenFromEnv(t *testing.T) {
	f := scanServer()
	inner := f.Handler()
	var got string
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		inner.ServeHTTP(w, r)
	}))
	defer httpServer.Close()

	t.Setenv("VENDOR_MCP_TOKEN", "s3cret")
	srv := remoteServer(httpServer.URL)
	srv.TokenEnv = "VENDOR_MCP_TOKEN"

	m := mcpclient.New()
	m.Start(context.Background(), []mcpclient.Server{srv})
	defer func() { _ = m.Close() }()

	if got := m.Statuses(); len(got) != 1 || got[0].Status != mcpclient.StatusReady {
		t.Fatalf("statuses = %+v, want ready", got)
	}
	if got != "Bearer s3cret" {
		t.Errorf("Authorization header = %q, want the token from the environment", got)
	}
}

// TestHTTPConnectorMissingTokenEnvIsAuthFailed covers §6: an unset token_env is
// an auth_failed lifecycle event naming the variable, not a startup refusal.
func TestHTTPConnectorMissingTokenEnvIsAuthFailed(t *testing.T) {
	t.Setenv("VENDOR_MCP_TOKEN", "")
	srv := remoteServer("https://mcp.vendor.example/mcp")
	srv.TokenEnv = "VENDOR_MCP_TOKEN"

	m := mcpclient.New()
	m.Start(context.Background(), []mcpclient.Server{srv})

	statuses := m.Statuses()
	if len(statuses) != 1 || statuses[0].Status != mcpclient.StatusAuthFailed {
		t.Fatalf("statuses = %+v, want auth_failed", statuses)
	}
	if !strings.Contains(statuses[0].Detail, "VENDOR_MCP_TOKEN") {
		t.Errorf("detail = %q, want the unset variable named", statuses[0].Detail)
	}
}

func TestManagerReplacesDescriptorsOnToolListChanged(t *testing.T) {
	f := scanServer()
	base := f.Connector()
	var hook func()
	rec := &eventRecorder{}
	m := mcpclient.New(
		mcpclient.WithEmitter(rec.emit),
		// The connector seam exposes the hook the streamable connector would
		// report through; the notification itself is proven in the transport
		// test, so this asserts what the manager does with it.
		mcpclient.WithHTTPConnector(func(ctx context.Context, srv mcpclient.Server) (*mcp.ClientSession, error) {
			hook = srv.Hooks.ToolListChanged
			return base(ctx, srv)
		}),
	)
	m.Start(context.Background(), []mcpclient.Server{{Name: "vendor", URL: "https://mcp.vendor.example/mcp"}})
	defer func() { _ = m.Close() }()

	if got := len(m.Tools()); got != 3 {
		t.Fatalf("tools = %d, want 3 before the change", got)
	}
	if hook == nil {
		t.Fatal("the manager supplied no tool-list-changed hook")
	}

	// The server grows a tool, then reports that its list moved.
	f.AddTool("extra", "A tool added later.", map[string]any{"type": "object", "properties": map[string]any{}})
	hook()

	if got := len(m.Tools()); got != 4 {
		t.Fatalf("tools = %d, want 4 after tools/list_changed", got)
	}
	var found bool
	for _, tool := range m.Tools() {
		if tool.Namespaced() == "mcp__vendor__extra" {
			found = true
		}
	}
	if !found {
		t.Error("mcp__vendor__extra did not join the registry")
	}
	if !rec.hasDetail("added extra") {
		t.Errorf("events = %+v, want one naming the added tool", rec.events)
	}
	if statuses := m.Statuses(); statuses[0].Status != mcpclient.StatusReady {
		t.Errorf("status = %q, want ready after the refresh", statuses[0].Status)
	}
}

func TestManagerReconnectsOnTheNextCallAfterADrop(t *testing.T) {
	f := scanServer()
	m := mcpclient.New(mcpclient.WithConnector(f.Connector()))
	m.Start(context.Background(), []mcpclient.Server{{Name: "nmap", Command: "nmap-mcp"}})
	defer func() { _ = m.Close() }()

	f.Disconnect()
	if !waitFor(t, func() bool {
		statuses := m.Statuses()
		return len(statuses) == 1 && statuses[0].Status == mcpclient.StatusFailed
	}) {
		t.Fatalf("statuses = %+v, want the drop to surface as failed", m.Statuses())
	}

	// The next call is the retry: one foreground attempt, never a background
	// loop.
	got, err := m.Call(context.Background(), "nmap", "scan", map[string]any{"target": "10.0.0.5"})
	if err != nil {
		t.Fatalf("Call() after a drop = %v, want one foreground reconnect", err)
	}
	if got != "scan of 10.0.0.5 complete" {
		t.Errorf("Call() = %q, want the server's result after reconnecting", got)
	}
	if statuses := m.Statuses(); statuses[0].Status != mcpclient.StatusReady {
		t.Errorf("status = %q, want ready after the reconnect", statuses[0].Status)
	}
}
