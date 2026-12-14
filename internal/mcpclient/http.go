package mcpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	// ErrAuthRequired reports a server that is reachable but rejected the
	// request with HTTP 401 or 403: a human must authorize it before its tools
	// exist. Nothing starts an authorization flow to satisfy a request; that is
	// the operator's act (ADR-0020).
	ErrAuthRequired = errors.New("the server requires authorization")
	// ErrAuthFailed reports a credential the harness cannot assemble, such as
	// a token_env that names an unset variable.
	ErrAuthFailed = errors.New("the server's authorization failed")
)

// HTTPConnector reaches a configured server over streamable HTTP
// (docs/mcp-remote-and-oauth.md §4). It sits beside StdioConnector behind the
// same Connector seam, so the app and the tests swap transports, never the
// manager.
//
// It also remembers the last authorization answer per server: a discovery call
// that returns 401 fails in the manager after Connect, where only the
// connector can still see the response status.
type HTTPConnector struct {
	mu   sync.Mutex
	last map[string]*responseStatus
}

// NewHTTPConnector builds the remote connector. One connector serves every
// configured server; each connection gets its own HTTP client built from that
// entry's limits.
func NewHTTPConnector() *HTTPConnector {
	return &HTTPConnector{last: map[string]*responseStatus{}}
}

// Connect dials one remote server, initializes the session, and returns it.
func (h *HTTPConnector) Connect(ctx context.Context, srv Server) (*mcp.ClientSession, error) {
	if strings.TrimSpace(srv.URL) == "" {
		return nil, fmt.Errorf("mcp server %q: a url is required for a remote server", srv.Name)
	}
	token := ""
	if srv.TokenEnv != "" {
		token = os.Getenv(srv.TokenEnv)
		if token == "" {
			return nil, fmt.Errorf("%w: %s is unset", ErrAuthFailed, srv.TokenEnv)
		}
	}
	status := &responseStatus{host: hostOf(srv.URL)}
	h.mu.Lock()
	h.last[srv.Name] = status
	h.mu.Unlock()

	opts := &mcp.ClientOptions{
		// An empty capability set overrides the SDK's historical default (roots
		// with listChanged): styx advertises no roots, sampling, or elicitation,
		// because it answers none of them (see refusingTransport). It still
		// handles notifications/tools/list_changed, which is not a capability
		// the client declares.
		Capabilities: &mcp.ClientCapabilities{},
	}

	transport := mcp.Transport(&mcp.StreamableClientTransport{
		Endpoint:     srv.URL,
		HTTPClient:   newHTTPClient(srv, token, status),
		MaxRetries:   srv.MaxRetries,
		MaxEventSize: srv.MaxResponseBytes,
	})
	transport = refusingTransport{
		inner:           transport,
		refused:         srv.Hooks.ServerRequest,
		toolListChanged: srv.Hooks.ToolListChanged,
	}

	connectTimeout := srv.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}
	connectCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "styx", Version: "1"}, opts)
	session, err := client.Connect(connectCtx, transport, nil)
	if err != nil {
		if authErr := status.error(); authErr != nil {
			return nil, authErr
		}
		return nil, err
	}
	return session, nil
}

// AuthError reports the authorization verdict of that server's last
// connection, or nil when the server did not reject the request.
func (h *HTTPConnector) AuthError(server string) error {
	h.mu.Lock()
	status := h.last[server]
	h.mu.Unlock()
	if status == nil {
		return nil
	}
	return status.error()
}

// newHTTPClient builds one server's HTTP client from its limits, never
// http.DefaultClient (docs/mcp-remote-and-oauth.md §4): the entry's timeouts,
// the response cap, and no redirect following.
func newHTTPClient(srv Server, token string, status *responseStatus) *http.Client {
	dialTimeout := srv.ConnectTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	// No proxy: HTTP_PROXY and HTTPS_PROXY are deliberately not consulted in
	// v1.3, because harness-side egress is its own trust decision (§16).
	base := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSHandshakeTimeout: dialTimeout,
	}
	var rt http.RoundTripper = base
	if srv.MaxResponseBytes > 0 {
		rt = capTransport{next: rt, max: int64(srv.MaxResponseBytes)}
	}
	if token != "" {
		rt = bearerTransport{next: rt, token: token}
	}
	rt = &statusRecorder{next: rt, status: status}

	timeout := srv.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Transport: rt,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Following a redirect would move the endpoint and the
			// Authorization header somewhere the operator never declared.
			return fmt.Errorf("mcp server %q: redirects are not followed", srv.Name)
		},
	}
}

// responseStatus is one connection's last authorization answer, recorded by the
// HTTP round trip that saw it.
type responseStatus struct {
	host string

	mu   sync.Mutex
	code int
}

// error reports the response as an authorization verdict, or nil.
func (s *responseStatus) error() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.code != http.StatusUnauthorized && s.code != http.StatusForbidden {
		return nil
	}
	return fmt.Errorf("%w: %s rejected the request with HTTP %d", ErrAuthRequired, s.host, s.code)
}

// statusRecorder records a 401 or 403 from any request on the connection.
type statusRecorder struct {
	next   http.RoundTripper
	status *responseStatus
}

func (r *statusRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		r.status.mu.Lock()
		r.status.code = resp.StatusCode
		r.status.mu.Unlock()
	}
	return resp, nil
}

// bearerTransport sends the token read from token_env. The header exists only
// on the wire: it is never a lifecycle detail, a tool result, or a log line.
type bearerTransport struct {
	next  http.RoundTripper
	token string
}

func (b bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

// capTransport bounds one response body. A chatty server must not eat the
// context window; the SDK's MaxEventSize bounds a single SSE event the same way.
type capTransport struct {
	next http.RoundTripper
	max  int64
}

func (t capTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		resp.Body = &cappedBody{ReadCloser: resp.Body, remaining: t.max}
	}
	return resp, nil
}

// cappedBody stops a body at its byte cap.
type cappedBody struct {
	io.ReadCloser
	remaining int64
}

func (c *cappedBody) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.ReadCloser.Read(p)
	c.remaining -= int64(n)
	return n, err
}

// refusingTransport answers server-initiated requests with a protocol error
// instead of passing them to the client (§4). A server does not get to invoke
// the model: that would be a second agent loop with none of the gate.
type refusingTransport struct {
	inner           mcp.Transport
	refused         func(method string)
	toolListChanged func()
}

func (t refusingTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &refusingConn{
		Connection:      conn,
		refused:         t.refused,
		toolListChanged: t.toolListChanged,
	}, nil
}

// refusingConn intercepts the server's requests on the connection.
type refusingConn struct {
	mcp.Connection
	refused         func(method string)
	toolListChanged func()
}

func (c *refusingConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		msg, err := c.Connection.Read(ctx)
		if err != nil {
			return nil, err
		}
		req, ok := msg.(*jsonrpc.Request)
		if !ok {
			return msg, nil
		}
		// The one server-initiated message styx acts on: the surface moved,
		// so the manager re-discovers it (§11).
		if req.Method == "notifications/tools/list_changed" {
			if c.toolListChanged != nil {
				c.toolListChanged()
			}
			return msg, nil
		}
		if !serverInitiated(req.Method) {
			return msg, nil
		}
		if c.refused != nil {
			c.refused(req.Method)
		}
		refusal := &jsonrpc.Response{
			ID: req.ID,
			Error: &jsonrpc.Error{
				Code:    jsonrpc.CodeMethodNotFound,
				Message: "styx does not answer server-initiated " + req.Method,
			},
		}
		if err := c.Write(ctx, refusal); err != nil {
			return nil, err
		}
	}
}

// serverInitiated reports whether a method is the server asking the client to
// do work: sampling, roots, and elicitation are all refused (§4).
func serverInitiated(method string) bool {
	switch {
	case method == "roots/list":
		return true
	case strings.HasPrefix(method, "sampling/"):
		return true
	case strings.HasPrefix(method, "elicitation/"):
		return true
	}
	return false
}

// hostOf names a URL's host for an error message: a host, never a path or a
// query that could carry a credential. An unparseable URL contributes no text
// at all, so nothing raw reaches an error string.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "the endpoint"
	}
	return u.Host
}
