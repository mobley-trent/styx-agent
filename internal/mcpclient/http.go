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
// It also remembers each server's last connection, because two answers a call
// needs are visible only here: a discovery call that returns 401 fails in the
// manager after Connect, and a body the cap cut leaves no result behind.
type HTTPConnector struct {
	mu     sync.Mutex
	states map[string]*connState
}

// NewHTTPConnector builds the remote connector. One connector serves every
// configured server; each connection gets its own HTTP client built from that
// entry's limits.
func NewHTTPConnector() *HTTPConnector {
	return &HTTPConnector{states: map[string]*connState{}}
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
	state := &connState{host: hostOf(srv.URL), limit: srv.MaxResponseBytes}
	h.mu.Lock()
	h.states[srv.Name] = state
	h.mu.Unlock()

	opts := &mcp.ClientOptions{
		// An empty capability set overrides the SDK's historical default (roots
		// with listChanged): styx advertises no roots, sampling, or elicitation,
		// because it answers none of them (see the middleware below).
		Capabilities: &mcp.ClientCapabilities{},
	}
	if srv.Hooks.ToolListChanged != nil {
		// The SDK opens its notification subscription only when it has a
		// handler for tools/list_changed, so the handler is what makes §11
		// reachable at all.
		opts.ToolListChangedHandler = func(context.Context, *mcp.ToolListChangedRequest) {
			srv.Hooks.ToolListChanged()
		}
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "styx", Version: "1"}, opts)
	if srv.Hooks.ServerRequest != nil {
		// A receiving middleware is the one seam that sees a server-initiated
		// request without replacing the connection. Wrapping the connection
		// would hide the transport's own session hook, and the transport would
		// then never open the stream its notifications arrive on.
		client.AddReceivingMiddleware(refuseServerRequests(srv.Hooks.ServerRequest))
	}

	// The transport detaches its connection context from this one, so a
	// timeout here bounds only the handshake (§2 connect_timeout).
	connectCtx, cancel := context.WithTimeout(ctx, connectTimeout(srv))
	defer cancel()

	transport := &mcp.StreamableClientTransport{
		Endpoint:     srv.URL,
		HTTPClient:   newHTTPClient(srv, token, state),
		OAuthHandler: srv.OAuth,
		MaxRetries:   srv.MaxRetries,
		// One cap bounds one response body and one SSE event. The body cap
		// cannot bound the long-lived notification stream (it spans the
		// session), so the per-event cap is what keeps that stream from
		// buffering without limit.
		MaxEventSize: srv.MaxResponseBytes,
	}
	session, err := client.Connect(connectCtx, transport, nil)
	if err != nil {
		if errors.Is(err, ErrAuthRequired) || errors.Is(err, ErrAuthFailed) {
			return nil, err
		}
		if authErr := state.authError(); authErr != nil {
			return nil, authErr
		}
		return nil, err
	}
	return session, nil
}

// refuseServerRequests answers a server-initiated request with a protocol error
// and reports it, so a server never gets to invoke the model (§4).
func refuseServerRequests(refused func(method string)) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if !serverInitiated(method) {
				return next(ctx, method, req)
			}
			refused(method)
			// CodeInvalidParams is the SDK's own choice for a request the client
			// does not support ("client does not support elicitation").
			// Method-not-found would be rewritten into a generic message by the
			// JSON-RPC layer, losing the reason the server gets to see.
			return nil, &jsonrpc.Error{
				Code:    jsonrpc.CodeInvalidParams,
				Message: "styx does not answer server-initiated " + method,
			}
		}
	}
}

// AuthError reports the authorization verdict of that server's last
// connection, or nil when the server did not reject the request.
func (h *HTTPConnector) AuthError(server string) error {
	if state := h.state(server); state != nil {
		return state.authError()
	}
	return nil
}

// Truncation reports the cap of that server's last connection and whether a
// response body was cut at it since the last ResetTruncation.
func (h *HTTPConnector) Truncation(server string) (int, bool) {
	if state := h.state(server); state != nil {
		return state.truncation()
	}
	return 0, false
}

// ResetTruncation clears that server's cut flag before a call, so each tool
// result reports its own truncation and no earlier one.
func (h *HTTPConnector) ResetTruncation(server string) {
	if state := h.state(server); state != nil {
		state.resetCut()
	}
}

// state returns that server's last connection state, or nil.
func (h *HTTPConnector) state(server string) *connState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.states[server]
}

// connState is what the round trips of one connection recorded: its host for
// error messages, its response cap, the last authorization answer, and whether
// the cap cut a body.
type connState struct {
	host  string
	limit int

	mu   sync.Mutex
	code int
	cut  bool
}

// authError reports the last response as an authorization verdict, or nil.
func (s *connState) authError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.code != http.StatusUnauthorized && s.code != http.StatusForbidden {
		return nil
	}
	return fmt.Errorf("%w: %s rejected the request with HTTP %d", ErrAuthRequired, s.host, s.code)
}

// recordResponse remembers a 401 or 403 from any request on the connection.
func (s *connState) recordResponse(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.code = code
}

// cutBody records that a response body stopped at the cap.
func (s *connState) cutBody() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cut = true
}

func (s *connState) resetCut() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cut = false
}

// truncation reports the cap and whether a body was cut at it since the reset.
func (s *connState) truncation() (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limit, s.cut
}

// newHTTPClient builds one server's HTTP client from its limits, never
// http.DefaultClient (docs/mcp-remote-and-oauth.md §4): the entry's timeouts,
// the response cap, and no redirect following.
func newHTTPClient(srv Server, token string, state *connState) *http.Client {
	dialTimeout := connectTimeout(srv)
	// No proxy: HTTP_PROXY and HTTPS_PROXY are deliberately not consulted in
	// v1.3, because harness-side egress is its own trust decision (§16).
	base := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSHandshakeTimeout: dialTimeout,
	}
	var rt http.RoundTripper = base
	if srv.MaxResponseBytes > 0 {
		rt = capTransport{next: rt, max: int64(srv.MaxResponseBytes), state: state}
	}
	if token != "" {
		rt = bearerTransport{next: rt, token: token}
	}
	rt = &statusRecorder{next: rt, state: state}

	timeout := requestTimeout(srv)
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

// statusRecorder records a 401 or 403 from any request on the connection.
type statusRecorder struct {
	next  http.RoundTripper
	state *connState
}

func (r *statusRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		r.state.recordResponse(resp.StatusCode)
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

// capTransport bounds one response body, so a chatty server cannot eat the
// context window. It leaves GET alone: that is the long-lived notification
// stream, which carries small events over the whole session rather than one
// response.
type capTransport struct {
	next  http.RoundTripper
	max   int64
	state *connState
}

func (t capTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil && req.Method != http.MethodGet {
		resp.Body = &cappedBody{ReadCloser: resp.Body, remaining: t.max, state: t.state}
	}
	return resp, nil
}

// cappedBody stops a body at its byte cap and records that it did.
type cappedBody struct {
	io.ReadCloser
	remaining int64
	state     *connState
}

func (c *cappedBody) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		c.state.cutBody()
		return 0, io.EOF
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.ReadCloser.Read(p)
	c.remaining -= int64(n)
	return n, err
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
