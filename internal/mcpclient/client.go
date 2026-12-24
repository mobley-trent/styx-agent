package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ToolPrefix namespaces every MCP-provided tool, so an external tool can never
// shadow a built-in and the policy rule table can target the whole family
// ("mcp__*") or one server ("mcp__nmap__*").
const ToolPrefix = "mcp__"

// NamespacedName is the tool name an MCP tool is exposed under:
// mcp__<server>__<tool>.
func NamespacedName(server, tool string) string {
	return ToolPrefix + server + "__" + tool
}

// SplitName reverses NamespacedName, reporting whether the name is an
// MCP-namespaced tool and returning its server and tool parts.
func SplitName(name string) (server, tool string, ok bool) {
	rest, found := strings.CutPrefix(name, ToolPrefix)
	if !found {
		return "", "", false
	}
	server, tool, found = strings.Cut(rest, "__")
	if !found || server == "" || tool == "" {
		return "", "", false
	}
	return server, tool, true
}

// Tool is one tool discovered from a connected server, in the shape the agent
// registry needs. The schema is the server's own input schema, carried
// verbatim: the harness validates against exactly what the server advertised.
type Tool struct {
	// Server is the configured server's name.
	Server string
	// Name is the server's own tool name, un-namespaced.
	Name string
	// Description is the server's model-facing description.
	Description string
	// Schema is the tool's input schema as raw JSON, normalized to a JSON
	// Schema object so the repair layer can always validate against it.
	Schema json.RawMessage
}

// Namespaced is the tool's name in the session registry.
func (t Tool) Namespaced() string { return NamespacedName(t.Server, t.Name) }

// Server is one configured MCP server to connect (§5.5,
// docs/mcp-remote-and-oauth.md §2). It mirrors the operator's config block
// without importing it: app maps config onto this shape, keeping this package
// independent of the config layer.
type Server struct {
	// Name identifies the server and namespaces its tools.
	Name string
	// Command is the executable to launch (stdio).
	Command string
	// Args are the command's arguments (stdio).
	Args []string
	// Env is extra environment entries (KEY=VALUE) for the process (stdio).
	Env []string
	// URL is the remote endpoint (http).
	URL string
	// TokenEnv names the environment variable holding a bearer token (http).
	TokenEnv string
	// OAuth is the authorization handler for an oauth remote server; nil for
	// bearer, none, or stdio. It hands out a stored oauth2.TokenSource and
	// never starts a flow from a session (ADR-0020).
	OAuth auth.OAuthHandler
	// Timeout is one request's budget (http).
	Timeout time.Duration
	// ConnectTimeout bounds dialing, TLS, and initialize (http).
	ConnectTimeout time.Duration
	// MaxResponseBytes caps one response body or SSE event (http).
	MaxResponseBytes int
	// MaxRetries is the transport's retry count for a failed request (http).
	MaxRetries int
	// Hooks are the manager's callbacks the connector reports through. They
	// are set by the manager, never by config.
	Hooks Hooks
}

// IsHTTP reports whether the server is reached over streamable HTTP.
func (s Server) IsHTTP() bool { return strings.TrimSpace(s.URL) != "" }

// connectTimeout is the entry's connect_timeout, or the §2 default.
func connectTimeout(srv Server) time.Duration {
	if srv.ConnectTimeout > 0 {
		return srv.ConnectTimeout
	}
	return 10 * time.Second
}

// requestTimeout is the entry's timeout, or the §2 default.
func requestTimeout(srv Server) time.Duration {
	if srv.Timeout > 0 {
		return srv.Timeout
	}
	return 30 * time.Second
}

// Hooks are the callbacks a connector may report through (docs/mcp-remote-and-
// oauth.md §4, §11). A nil field drops the report.
type Hooks struct {
	// ToolListChanged is called when the server reports that its tool list
	// moved, so the manager can re-discover and replace its descriptors.
	ToolListChanged func()
	// ServerRequest is called when the server asks the client to do work
	// (sampling, roots, elicitation), which styx refuses.
	ServerRequest func(method string)
}

// Status is one server's connection lifecycle (§5.5, §9.1).
type Status string

const (
	// StatusConnecting is a server being launched and initialized.
	StatusConnecting Status = "connecting"
	// StatusReady is a connected server whose tools are registered.
	StatusReady Status = "ready"
	// StatusFailed is a server that could not launch, or whose connection
	// dropped. Its tools are not available.
	StatusFailed Status = "failed"
	// StatusClosed is a server the harness shut down cleanly.
	StatusClosed Status = "closed"
	// StatusAuthRequired is a reachable server that rejected the request for
	// lack of a usable grant. Its tools are not available until a human
	// authorizes it.
	StatusAuthRequired Status = "auth_required"
	// StatusAuthFailed is a server whose authorization could not be assembled
	// or was refused: an unset token_env, or a flow that failed.
	StatusAuthFailed Status = "auth_failed"
)

// ServerStatus is one server's lifecycle, as the TUI and the status line
// render it.
type ServerStatus struct {
	// Name is the configured server's name.
	Name string
	// Status is its lifecycle state.
	Status Status
	// Detail is a human-readable note: the launch failure, the disconnect, or
	// the tool count.
	Detail string
	// Tools is how many tools the server contributes.
	Tools int
}

// Event reports one lifecycle transition. It is what the harness forwards onto
// the session event bus, so a connection, a failure, or a disconnect is never
// silent (§4.3, §5.5).
type Event struct {
	// Server is the configured server's name.
	Server string
	// Status is the new state.
	Status Status
	// Detail is a human-readable note.
	Detail string
	// Tools is how many tools the server contributes, for a ready transition.
	Tools int
}

// Connector connects one configured server and returns its initialized
// session. It is the seam that keeps the manager testable: production launches
// a subprocess over stdio, while tests (and the harness's test options)
// substitute an in-memory server. It is also the seam that keeps the SDK type
// out of the app layer's option struct.
type Connector func(ctx context.Context, srv Server) (*mcp.ClientSession, error)

// Manager owns the session's MCP servers: it launches them over stdio,
// discovers their tools, exposes them to the agent, and reports their
// lifecycle. It is safe for concurrent use.
//
// A server that fails to launch or drops mid-session is a lifecycle event and
// a tool-level error, never a harness crash: the rest of the session keeps
// working.
type Manager struct {
	mu sync.Mutex
	// connectMu serializes connects, so a foreground reconnect and a startup
	// connect cannot both register one server's tools.
	connectMu    sync.Mutex
	order        []string
	servers      map[string]Server
	sessions     map[string]*mcp.ClientSession
	statuses     map[string]ServerStatus
	tools        []Tool
	closing      map[*mcp.ClientSession]bool
	requestNoted map[string]bool

	emit          func(Event)
	connector     Connector
	httpConnector Connector
	// remote is the shipped HTTP connector's per-server state, asked for the two
	// answers only it can give: an authorization verdict after a discovery call
	// failed (§9), and whether the response cap cut a body so the result can
	// say so (§3). It is nil when the HTTP connector was substituted.
	remote interface {
		AuthError(server string) error
		Truncation(server string) (limit int, cut bool)
		ResetTruncation(server string)
	}
}

// Option configures a Manager.
type Option func(*Manager)

// WithEmitter sets the lifecycle sink. Nil drops lifecycle events.
func WithEmitter(emit func(Event)) Option {
	return func(m *Manager) {
		if emit != nil {
			m.emit = emit
		}
	}
}

// WithConnector replaces how a stdio server is connected. It is the seam tests
// use to substitute an in-memory server for a launched subprocess. Nil keeps
// the stdio launch.
func WithConnector(c Connector) Option {
	return func(m *Manager) {
		if c != nil {
			m.connector = c
		}
	}
}

// WithHTTPConnector replaces how a remote server is connected. Nil keeps the
// streamable-HTTP connector, which is what production uses.
func WithHTTPConnector(c Connector) Option {
	return func(m *Manager) {
		if c != nil {
			m.httpConnector = c
			// A substituted connector has its own failure semantics: the
			// manager no longer asks the shipped one for an auth verdict or a
			// truncation.
			m.remote = nil
		}
	}
}

// New builds a Manager.
func New(opts ...Option) *Manager {
	httpConnector := NewHTTPConnector()
	m := &Manager{
		servers:       map[string]Server{},
		sessions:      map[string]*mcp.ClientSession{},
		statuses:      map[string]ServerStatus{},
		closing:       map[*mcp.ClientSession]bool{},
		requestNoted:  map[string]bool{},
		emit:          func(Event) {},
		httpConnector: httpConnector.Connect,
		remote:        httpConnector,
	}
	for _, opt := range opts {
		opt(m)
	}
	if m.connector == nil {
		m.connector = StdioConnector
	}
	return m
}

// StdioConnector launches a server as a subprocess and speaks MCP over its
// stdin/stdout (§5.5). The command is operator-configured by design, which is
// exactly why the harness gates the resulting tools through the policy engine.
func StdioConnector(ctx context.Context, srv Server) (*mcp.ClientSession, error) {
	//nolint:gosec // the command is operator-configured by design (§5.5, §10.3).
	cmd := exec.CommandContext(ctx, srv.Command, srv.Args...)
	if len(srv.Env) > 0 {
		cmd.Env = append(cmd.Environ(), srv.Env...)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "styx", Version: "1"}, nil)
	return client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
}

// Start connects every server, in order, discovering its tools. A server that
// fails is recorded as failed and reported; it never aborts the others, and it
// never aborts the session. Start is idempotent per server: a server already
// connected is left alone.
func (m *Manager) Start(ctx context.Context, servers []Server) {
	for _, srv := range servers {
		m.startOne(ctx, srv)
	}
}

// startOne connects one server and records its lifecycle. A server already
// connected is left alone, so Start is safe to call again.
func (m *Manager) startOne(ctx context.Context, srv Server) {
	m.connectMu.Lock()
	defer m.connectMu.Unlock()

	m.mu.Lock()
	_, connected := m.sessions[srv.Name]
	m.mu.Unlock()
	if connected {
		return
	}

	// The manager supplies the callbacks a connector reports through: a
	// tool-list change re-discovers that server (§11), and a server-initiated
	// request produces one lifecycle note (§4).
	srv.Hooks = Hooks{
		ToolListChanged: func() { m.refreshTools(srv.Name) },
		ServerRequest:   func(method string) { m.noteServerRequest(srv.Name, method) },
	}
	m.mu.Lock()
	m.servers[srv.Name] = srv
	m.mu.Unlock()

	m.setStatus(srv.Name, ServerStatus{Name: srv.Name, Status: StatusConnecting})

	connect := m.connector
	if srv.IsHTTP() {
		connect = m.httpConnector
	}
	session, err := connect(ctx, srv)
	if err != nil {
		m.recordFailure(srv.Name, "launch failed", err)
		return
	}

	tools, err := discover(ctx, srv.Name, session)
	if err != nil {
		_ = session.Close()
		m.recordFailure(srv.Name, "tool discovery failed", err)
		return
	}

	m.mu.Lock()
	m.sessions[srv.Name] = session
	if !m.connected(srv.Name) {
		m.order = append(m.order, srv.Name)
	}
	m.tools = append(removeServerTools(m.tools, srv.Name), tools...)
	m.statuses[srv.Name] = ServerStatus{
		Name:   srv.Name,
		Status: StatusReady,
		Detail: fmt.Sprintf("%d tool(s)", len(tools)),
		Tools:  len(tools),
	}
	m.mu.Unlock()

	m.emitEvent(Event{Server: srv.Name, Status: StatusReady, Detail: fmt.Sprintf("%d tool(s)", len(tools)), Tools: len(tools)})

	// Watch for an unexpected termination, so a crash surfaces in the TUI even
	// when no call is in flight (§5.5).
	go m.watch(srv.Name, session)
}

// connected reports whether the server already appears in the connection
// order. It must be called with mu held.
func (m *Manager) connected(server string) bool {
	for _, name := range m.order {
		if name == server {
			return true
		}
	}
	return false
}

// recordFailure maps a connect or discovery failure onto the state it implies
// (docs/mcp-remote-and-oauth.md §9): an authorization verdict is actionable and
// keeps its own state, and everything else is a plain failure.
func (m *Manager) recordFailure(server, stage string, err error) {
	if errors.Is(err, ErrAuthFailed) {
		m.setTerminal(server, StatusAuthFailed, fmt.Sprintf("%s: %v", stage, err))
		return
	}
	if errors.Is(err, ErrAuthRequired) {
		m.authRequired(server, stage, err)
		return
	}
	// A discovery call fails in the manager, after the connector returned, so
	// ask the connector whether the last answer was an authorization refusal.
	if m.remote != nil {
		if authErr := m.remote.AuthError(server); authErr != nil {
			m.authRequired(server, stage, authErr)
			return
		}
	}
	m.fail(server, fmt.Sprintf("%s: %v", stage, err))
}

// discover lists a server's tools and normalizes each schema.
func discover(ctx context.Context, server string, session *mcp.ClientSession) ([]Tool, error) {
	var out []Tool
	params := &mcp.ListToolsParams{}
	for {
		res, err := session.ListTools(ctx, params)
		if err != nil {
			return nil, err
		}
		for _, t := range res.Tools {
			out = append(out, Tool{
				Server:      server,
				Name:        t.Name,
				Description: t.Description,
				Schema:      normalizeSchema(t.InputSchema),
			})
		}
		if res.NextCursor == "" {
			break
		}
		params.Cursor = res.NextCursor
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// normalizeSchema renders a server's input schema as a JSON Schema object.
// A server that advertises no schema, or an unparseable one, gets the empty
// object schema: the harness still validates against it (and an empty schema
// accepts any object), rather than trusting the server's strictness.
func normalizeSchema(schema any) json.RawMessage {
	if schema == nil {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	b, err := json.Marshal(schema)
	if err != nil {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil || obj == nil {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return b
}

// watch reports a session that ended without the harness closing it.
func (m *Manager) watch(server string, session *mcp.ClientSession) {
	err := session.Wait()

	m.mu.Lock()
	if m.closing[session] {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	detail := "the server disconnected"
	if err != nil {
		detail = fmt.Sprintf("the server disconnected: %v", err)
	}
	m.fail(server, detail)
}

// authRequiredHint is the fix both the lifecycle detail and the tool error
// name for an un-authorized server (§5, §9, §13).
func authRequiredHint(server string) string {
	return fmt.Sprintf("run styx mcp auth %s or use /mcp to authorize it", server)
}

// authRequiredError is the tool error for an un-authorized server. It names
// the fix, never starts a flow, and never carries a credential (ADR-0020).
func authRequiredError(server string) error {
	return fmt.Errorf("mcp server %q needs authorization; %s; its tools are unavailable", server, authRequiredHint(server))
}

// authRequired records a server that needs an operator-authorized grant and
// names the fix (§5, §9, §13).
func (m *Manager) authRequired(server, stage string, err error) {
	m.setTerminal(server, StatusAuthRequired, fmt.Sprintf("%s: %v; the server needs authorization: %s", stage, err, authRequiredHint(server)))
}

// MarkAuthFailed records that an authorization flow for this server was
// cancelled, timed out, or refused (§7, §9).
func (m *Manager) MarkAuthFailed(server, detail string) {
	m.setTerminal(server, StatusAuthFailed, detail)
}

// Reconnect drops a server's current connection and starts it again from its
// configured entry, so a newly stored grant registers the tools it was hiding
// behind a 401 (§7, §9). It reports false for a server this manager does not
// know.
func (m *Manager) Reconnect(ctx context.Context, server string) bool {
	m.mu.Lock()
	srv, known := m.servers[server]
	session := m.sessions[server]
	if !known {
		m.mu.Unlock()
		return false
	}
	if session != nil {
		m.closing[session] = true
		delete(m.sessions, server)
	}
	m.tools = removeServerTools(m.tools, server)
	m.mu.Unlock()
	if session != nil {
		_ = session.Close()
	}
	m.startOne(ctx, srv)
	return true
}

// fail records a server as failed and reports it once.
func (m *Manager) fail(server, detail string) {
	m.mu.Lock()
	if m.statuses[server].Status == StatusFailed {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	m.setTerminal(server, StatusFailed, detail)
}

// setTerminal records a state in which the server's tools are unavailable. The
// session is dropped so the next call is the one that attempts a reconnect
// (§4, §9): nothing reconnects in the background.
func (m *Manager) setTerminal(server string, status Status, detail string) {
	m.mu.Lock()
	prev := m.statuses[server]
	if prev.Status == status && prev.Detail == detail {
		m.mu.Unlock()
		return
	}
	m.statuses[server] = ServerStatus{Name: server, Status: status, Detail: detail}
	// Mark the dropped session as closing before deleting it, so its watch
	// goroutine does not later overwrite this actionable state with a plain
	// failure when Wait returns.
	stale := m.sessions[server]
	if stale != nil {
		m.closing[stale] = true
		delete(m.sessions, server)
	}
	m.tools = removeServerTools(m.tools, server)
	m.mu.Unlock()
	if stale != nil {
		_ = stale.Close()
	}

	m.emitEvent(Event{Server: server, Status: status, Detail: detail})
}

// setStatus records a transient lifecycle state.
func (m *Manager) setStatus(server string, st ServerStatus) {
	m.mu.Lock()
	m.statuses[server] = st
	m.mu.Unlock()
	m.emitEvent(Event{Server: server, Status: st.Status, Detail: st.Detail, Tools: st.Tools})
}

// emitEvent publishes one lifecycle event.
func (m *Manager) emitEvent(ev Event) {
	if m.emit != nil {
		m.emit(ev)
	}
}

// Tools returns the discovered tools of every ready server, in a stable order.
func (m *Manager) Tools() []Tool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Tool(nil), m.tools...)
}

// Statuses returns every server's lifecycle, in connection order followed by
// any that never connected, sorted by name within that grouping.
func (m *Manager) Statuses() []ServerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ServerStatus, 0, len(m.statuses))
	seen := make(map[string]bool, len(m.statuses))
	for _, name := range m.order {
		if st, ok := m.statuses[name]; ok && !seen[name] {
			out = append(out, st)
			seen[name] = true
		}
	}
	rest := make([]string, 0, len(m.statuses))
	for name := range m.statuses {
		if !seen[name] {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	for _, name := range rest {
		out = append(out, m.statuses[name])
	}
	return out
}

// Call invokes a tool on its server and returns its rendered result. A server
// that is not connected, or that fails or drops during the call, is a
// tool-level error the model sees — never a harness crash (§5.5).
func (m *Manager) Call(ctx context.Context, server, tool string, args map[string]any) (string, error) {
	m.mu.Lock()
	session, ok := m.sessions[server]
	st := m.statuses[server]
	configured, known := m.servers[server]
	m.mu.Unlock()
	if !ok {
		// An authorization state is actionable, not retryable: the fix is the
		// operator's command, so nothing reconnects on its behalf (§5, §9).
		if st.Status == StatusAuthRequired {
			return "", authRequiredError(server)
		}
		if st.Status == StatusAuthFailed {
			return "", fmt.Errorf("mcp server %q could not be authorized: %s", server, st.Detail)
		}
		if known {
			// One foreground attempt, inside this call's own budget (§4, §9).
			m.startOne(ctx, configured)
			m.mu.Lock()
			session, ok = m.sessions[server]
			st = m.statuses[server]
			m.mu.Unlock()
		}
	}
	if !ok {
		if st.Detail != "" {
			return "", fmt.Errorf("mcp server %q is unavailable: %s", server, st.Detail)
		}
		return "", fmt.Errorf("mcp server %q is not connected", server)
	}
	if args == nil {
		args = map[string]any{}
	}
	if m.remote != nil {
		m.remote.ResetTruncation(server)
	}

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		// A mid-session 401 or 403 moves the server to auth_required without
		// starting a flow: the operator authorizes through /mcp or
		// `styx mcp auth <server>` (ADR-0020, §9).
		if errors.Is(err, ErrAuthRequired) {
			m.authRequired(server, "call", err)
			return "", authRequiredError(server)
		}
		if m.remote != nil {
			if authErr := m.remote.AuthError(server); authErr != nil {
				m.authRequired(server, "call", authErr)
				return "", authRequiredError(server)
			}
		}
		if errors.Is(err, mcp.ErrConnectionClosed) {
			m.fail(server, fmt.Sprintf("the server disconnected during %s", tool))
			return "", fmt.Errorf("mcp server %q is no longer connected (it crashed or disconnected); its tools are unavailable", server)
		}
		// A body cut at max_response_bytes cannot be decoded, so there is no
		// partial result: the cut itself is what the model is told (§3).
		if limit, cut := m.truncation(server, err); cut {
			// The SDK fails the connection on a decode error, so the cut costs
			// the connection too, and the next call reconnects it (§3, §9).
			return "", fmt.Errorf("mcp tool %s was cut off: the response exceeded max_response_bytes (%d bytes), so it could not be read, and the connection was reset; ask the server for a smaller result (the next call reconnects)", NamespacedName(server, tool), limit)
		}
		return "", fmt.Errorf("mcp tool %s failed: %w", NamespacedName(server, tool), err)
	}

	text := renderResult(res)
	if res.IsError {
		return "", fmt.Errorf("mcp tool %s reported an error: %s", NamespacedName(server, tool), text)
	}
	// A result that survived the cap is still marked, so the model knows the
	// server's answer was bounded either way.
	if limit, cut := m.truncation(server, nil); cut {
		text += fmt.Sprintf("\n[%s: response truncated at max_response_bytes (%d bytes)]", NamespacedName(server, tool), limit)
	}
	return text, nil
}

// truncation reports whether this call hit the remote response cap, and the
// limit it hit. The body cap records its own cut; the SDK's per-event cap does
// not, so its error text is the only signal that the cap, and not the network,
// ended the response.
func (m *Manager) truncation(server string, err error) (int, bool) {
	if m.remote == nil {
		return 0, false
	}
	limit, cut := m.remote.Truncation(server)
	if cut {
		return limit, true
	}
	if err != nil && strings.Contains(err.Error(), "SSE event exceeded") {
		return limit, true
	}
	return 0, false
}

// renderResult flattens a tool result's content into text. Text content is
// concatenated; any other content type is rendered as its JSON encoding, so
// nothing the server returned is silently dropped.
func renderResult(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
			if !strings.HasSuffix(tc.Text, "\n") {
				b.WriteByte('\n')
			}
			continue
		}
		if encoded, err := json.Marshal(c); err == nil {
			b.Write(encoded)
			b.WriteByte('\n')
		}
	}
	if res.StructuredContent != nil {
		if encoded, err := json.Marshal(res.StructuredContent); err == nil {
			b.Write(encoded)
			b.WriteByte('\n')
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// refreshTools re-discovers one server's tools after
// notifications/tools/list_changed and replaces that server's descriptors
// (docs/mcp-remote-and-oauth.md §11). Nothing is admitted un-gated: the
// registry is rebuilt from these descriptors and every call is still decided by
// the policy engine. A failed re-discovery is the failure §9 describes; the
// previous descriptors are dropped with the connection they belonged to.
func (m *Manager) refreshTools(server string) {
	m.mu.Lock()
	session := m.sessions[server]
	srv := m.servers[server]
	before := serverTools(m.tools, server)
	m.mu.Unlock()
	if session == nil {
		return
	}

	timeout := requestTimeout(srv)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tools, err := discover(ctx, server, session)
	if err != nil {
		m.fail(server, fmt.Sprintf("tool discovery failed after the server's tool list changed: %v", err))
		return
	}

	detail := toolChange(before, tools)
	m.mu.Lock()
	m.tools = append(removeServerTools(m.tools, server), tools...)
	m.statuses[server] = ServerStatus{Name: server, Status: StatusReady, Detail: detail, Tools: len(tools)}
	m.mu.Unlock()
	m.emitEvent(Event{Server: server, Status: StatusReady, Detail: detail, Tools: len(tools)})
}

// noteServerRequest records one lifecycle note per server that asked the client
// to do work, so the refusal is visible rather than silent (§4).
func (m *Manager) noteServerRequest(server, method string) {
	m.mu.Lock()
	if m.requestNoted[server] {
		m.mu.Unlock()
		return
	}
	m.requestNoted[server] = true
	status := m.statuses[server].Status
	m.mu.Unlock()

	m.emitEvent(Event{
		Server: server,
		Status: status,
		Detail: fmt.Sprintf("refused a server-initiated request (%s): styx does not answer it", method),
	})
}

// toolChange names what a re-discovery added or removed, so the lifecycle event
// says what moved rather than only a new count.
func toolChange(before, after []Tool) string {
	had := make(map[string]bool, len(before))
	for _, t := range before {
		had[t.Name] = true
	}
	have := make(map[string]bool, len(after))
	for _, t := range after {
		have[t.Name] = true
	}
	var added, removed []string
	for _, t := range after {
		if !had[t.Name] {
			added = append(added, t.Name)
		}
	}
	for _, t := range before {
		if !have[t.Name] {
			removed = append(removed, t.Name)
		}
	}
	detail := fmt.Sprintf("%d tool(s)", len(after))
	if len(added) > 0 {
		detail += ", added " + strings.Join(added, ", ")
	}
	if len(removed) > 0 {
		detail += ", removed " + strings.Join(removed, ", ")
	}
	return "tools changed: " + detail
}

// serverTools returns one server's descriptors from a tool slice.
func serverTools(tools []Tool, server string) []Tool {
	out := make([]Tool, 0, len(tools))
	for _, t := range tools {
		if t.Server == server {
			out = append(out, t)
		}
	}
	return out
}

// Close shuts every connected server down cleanly and records the transitions.
func (m *Manager) Close() error {
	m.mu.Lock()
	names := append([]string(nil), m.order...)
	sessions := make(map[string]*mcp.ClientSession, len(m.sessions))
	for k, v := range m.sessions {
		sessions[k] = v
	}
	for _, session := range m.sessions {
		m.closing[session] = true
	}
	m.sessions = map[string]*mcp.ClientSession{}
	m.mu.Unlock()

	var errs []error
	for _, name := range names {
		session, ok := sessions[name]
		if !ok {
			// The server already dropped: its failure is the visible state.
			continue
		}
		if err := session.Close(); err != nil {
			errs = append(errs, fmt.Errorf("mcp server %s: %w", name, err))
		}
		m.mu.Lock()
		// A server that already failed keeps its failure as the visible
		// state: "closed" would erase the reason the operator needs.
		if m.statuses[name].Status != StatusFailed {
			m.statuses[name] = ServerStatus{Name: name, Status: StatusClosed, Detail: "closed"}
			m.mu.Unlock()
			m.emitEvent(Event{Server: name, Status: StatusClosed, Detail: "closed"})
			continue
		}
		m.mu.Unlock()
	}
	return errors.Join(errs...)
}

// removeServerTools drops one server's tools from a tool slice. It copies
// rather than filtering in place: the slice's backing array must not be
// mutated under a caller that read it earlier.
func removeServerTools(tools []Tool, server string) []Tool {
	out := make([]Tool, 0, len(tools))
	for _, t := range tools {
		if t.Server != server {
			out = append(out, t)
		}
	}
	return out
}
