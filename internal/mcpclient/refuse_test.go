package mcpclient

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// stubConn is a connection whose reads are scripted, so the transport wrapper's
// decisions are asserted without a server or a network.
type stubConn struct {
	reads   []jsonrpc.Message
	written []jsonrpc.Message
}

func (c *stubConn) Read(context.Context) (jsonrpc.Message, error) {
	if len(c.reads) == 0 {
		return nil, io.EOF
	}
	msg := c.reads[0]
	c.reads = c.reads[1:]
	return msg, nil
}

func (c *stubConn) Write(_ context.Context, msg jsonrpc.Message) error {
	c.written = append(c.written, msg)
	return nil
}

func (c *stubConn) Close() error      { return nil }
func (c *stubConn) SessionID() string { return "stub" }

// stubTransport hands the stub connection to the wrapper.
type stubTransport struct{ conn *stubConn }

func (t stubTransport) Connect(context.Context) (mcp.Connection, error) { return t.conn, nil }

func serverRequest(id float64, method string) *jsonrpc.Request {
	wireID, err := jsonrpc.MakeID(id)
	if err != nil {
		panic(err)
	}
	return &jsonrpc.Request{ID: wireID, Method: method}
}

// TestRefusingTransportRefusesServerInitiatedRequests pins §4: a server that
// asks the client to sample, list roots, or elicit gets a protocol error, and
// the refusal is visible as one lifecycle note.
func TestRefusingTransportRefusesServerInitiatedRequests(t *testing.T) {
	methods := []string{"sampling/createMessage", "roots/list", "elicitation/create"}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			notice := serverRequest(1, "notifications/tools/list_changed")
			conn := &stubConn{reads: []jsonrpc.Message{serverRequest(7, method), notice}}
			var refused []string
			wrapped, err := refusingTransport{
				inner:   stubTransport{conn: conn},
				refused: func(m string) { refused = append(refused, m) },
			}.Connect(context.Background())
			if err != nil {
				t.Fatalf("Connect() = %v", err)
			}

			// The request is answered, not passed to the client, and the next
			// message is delivered.
			msg, err := wrapped.Read(context.Background())
			if err != nil {
				t.Fatalf("Read() = %v", err)
			}
			if _, ok := msg.(*jsonrpc.Request); !ok {
				t.Errorf("Read() = %T, want the message after the refused request", msg)
			}
			if len(refused) != 1 || refused[0] != method {
				t.Errorf("refused = %v, want exactly %q", refused, method)
			}
			if len(conn.written) != 1 {
				t.Fatalf("written = %d, want one protocol error", len(conn.written))
			}
			resp, ok := conn.written[0].(*jsonrpc.Response)
			if !ok {
				t.Fatalf("written = %T, want a JSON-RPC response", conn.written[0])
			}
			var wireErr *jsonrpc.Error
			if !errors.As(resp.Error, &wireErr) {
				t.Fatalf("response error = %v, want a JSON-RPC error", resp.Error)
			}
			if wireErr.Message == "" {
				t.Error("the refusal carries no message")
			}
			if wireErr.Code != jsonrpc.CodeMethodNotFound {
				t.Errorf("error code = %d, want method not found", wireErr.Code)
			}
		})
	}
}

// TestRefusingTransportReportsToolListChanges pins §11: the notification passes
// through and the manager's hook runs, so a moved surface is re-discovered.
func TestRefusingTransportReportsToolListChanges(t *testing.T) {
	conn := &stubConn{reads: []jsonrpc.Message{
		&jsonrpc.Request{Method: "notifications/tools/list_changed"},
	}}
	changed := 0
	wrapped, err := refusingTransport{
		inner:           stubTransport{conn: conn},
		toolListChanged: func() { changed++ },
	}.Connect(context.Background())
	if err != nil {
		t.Fatalf("Connect() = %v", err)
	}
	msg, err := wrapped.Read(context.Background())
	if err != nil {
		t.Fatalf("Read() = %v", err)
	}
	if req, ok := msg.(*jsonrpc.Request); !ok || req.Method != "notifications/tools/list_changed" {
		t.Errorf("Read() = %v, want the notification passed through", msg)
	}
	if changed != 1 {
		t.Errorf("tool-list-changed calls = %d, want 1", changed)
	}
	if len(conn.written) != 0 {
		t.Errorf("written = %d, want no response to a notification", len(conn.written))
	}
}

// TestRefusingTransportPassesOrdinaryMessages proves the wrapper is transparent
// for everything else.
func TestRefusingTransportPassesOrdinaryMessages(t *testing.T) {
	resp := &jsonrpc.Response{}
	conn := &stubConn{reads: []jsonrpc.Message{resp}}
	called := false
	wrapped, err := refusingTransport{
		inner:           stubTransport{conn: conn},
		refused:         func(string) { called = true },
		toolListChanged: func() { called = true },
	}.Connect(context.Background())
	if err != nil {
		t.Fatalf("Connect() = %v", err)
	}
	if _, err := wrapped.Read(context.Background()); err != nil {
		t.Fatalf("Read() = %v", err)
	}
	if called {
		t.Error("the wrapper reported an ordinary message")
	}
	if len(conn.written) != 0 {
		t.Error("the wrapper wrote to the connection")
	}
}
