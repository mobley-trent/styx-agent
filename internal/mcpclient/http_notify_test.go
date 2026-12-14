package mcpclient_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/mobley-trent/styx-agent/internal/mcpclient"
)

// TestHTTPConnectorToolListChangeReplacesDescriptors is the end-to-end §11 test:
// a real streamable-HTTP connection, a server that grows a tool, and the
// manager's registry following it. It fails if the notification never reaches
// the client, which is exactly the bug a connection wrapper caused once: the
// transport only opens its notification stream when its own session hook runs.
func TestHTTPConnectorToolListChangeReplacesDescriptors(t *testing.T) {
	f := scanServer()
	httpServer := httptest.NewServer(f.Handler())
	defer httpServer.Close()

	rec := &eventRecorder{}
	m := mcpclient.New(mcpclient.WithEmitter(rec.emit))
	m.Start(context.Background(), []mcpclient.Server{remoteServer(httpServer.URL)})
	defer func() { _ = m.Close() }()

	if got := len(m.Tools()); got != 3 {
		t.Fatalf("tools = %d, want 3 before the change", got)
	}

	// The server grows a tool on the connection the client already holds; the
	// SDK's server sends notifications/tools/list_changed with it.
	f.AddTool("extra", "A tool added later.", map[string]any{"type": "object", "properties": map[string]any{}})

	if !waitFor(t, func() bool { return len(m.Tools()) == 4 }) {
		t.Fatalf("tools = %d after tools/list_changed, events = %+v; the notification never reached the client", len(m.Tools()), rec.events)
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
	if !waitFor(t, func() bool { return rec.hasDetail("added extra") }) {
		t.Errorf("events = %+v, want one naming the added tool", rec.events)
	}
	if statuses := m.Statuses(); statuses[0].Status != mcpclient.StatusReady {
		t.Errorf("status = %q, want ready after the refresh", statuses[0].Status)
	}
}

// TestHTTPConnectorRefusesServerInitiatedRequests proves §4 on a real
// connection: the server asks the client for roots, and styx answers with a
// protocol error and one lifecycle note.
func TestHTTPConnectorRefusesServerInitiatedRequests(t *testing.T) {
	f := scanServer()
	httpServer := httptest.NewServer(f.Handler())
	defer httpServer.Close()

	rec := &eventRecorder{}
	m := mcpclient.New(mcpclient.WithEmitter(rec.emit))
	m.Start(context.Background(), []mcpclient.Server{remoteServer(httpServer.URL)})
	defer func() { _ = m.Close() }()

	// A tool call is what gives the server session to send the request on.
	if _, err := m.Call(context.Background(), "vendor", "version", nil); err != nil {
		t.Fatalf("Call() = %v", err)
	}

	err := f.AskRoots(context.Background())
	if err == nil {
		t.Fatal("roots/list was answered; styx must refuse server-initiated requests")
	}
	var wireErr *jsonrpc.Error
	if !errors.As(err, &wireErr) {
		t.Fatalf("roots/list error = %v, want a JSON-RPC protocol error", err)
	}
	if wireErr.Code != jsonrpc.CodeInvalidParams {
		t.Errorf("error code = %d, want the client's refusal code -32602", wireErr.Code)
	}
	if !strings.Contains(wireErr.Message, "styx does not answer") {
		t.Errorf("refusal message = %q, want styx's own refusal", wireErr.Message)
	}
	if !rec.hasDetail("refused a server-initiated request (roots/list)") {
		t.Errorf("events = %+v, want one note naming the refusal", rec.events)
	}
}

// TestHTTPConnectorRefusesAnOversizedNotification covers §3's second bound: the
// standalone notification stream is exempt from the body cap (it spans the
// session), so max_response_bytes must bound one event on it instead. A single
// event that never terminates at the cap is refused, not buffered, and the
// failure is visible rather than a stream that grows in memory.
func TestHTTPConnectorRefusesAnOversizedNotification(t *testing.T) {
	f := scanServer()
	inner := f.Handler()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			inner.ServeHTTP(w, r)
			return
		}
		// The notification stream: one well-formed 64 KiB notification, sent as
		// a single data field that never terminates, and then held open. A
		// client with no event cap would sit on it and wait for more, so the
		// test's timeout is what catches that.
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, ok := w.(http.Flusher)
		if !ok {
			return
		}
		event := `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"` +
			strings.Repeat("x", 64<<10) + `"}}`
		_, _ = io.WriteString(w, "data: "+event)
		flusher.Flush()
		<-r.Context().Done()
	}))
	defer httpServer.Close()

	srv := remoteServer(httpServer.URL)
	srv.MaxResponseBytes = 8192
	srv.MaxRetries = 0

	session, err := mcpclient.NewHTTPConnector().Connect(context.Background(), srv)
	if err != nil {
		t.Fatalf("Connect() = %v, want a live session before the event", err)
	}
	defer func() { _ = session.Close() }()

	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the oversized event was buffered for 5s; max_response_bytes must refuse it")
	}
	if err == nil {
		t.Fatal("the session ended cleanly; an oversized event must be refused with an error")
	}
	for _, want := range []string{"SSE event exceeded", "8192"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("session error = %q, want it to contain %q", err, want)
		}
	}
}
