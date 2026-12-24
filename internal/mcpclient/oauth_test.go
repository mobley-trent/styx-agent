package mcpclient_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"golang.org/x/oauth2"

	"github.com/mobley-trent/styx-agent/internal/mcpclient"
	"github.com/mobley-trent/styx-agent/internal/mcpclient/fakeserver"
)

// oauthTestHandler is an auth.OAuthHandler whose stored grant a test can set:
// before the grant exists TokenSource is nil and Authorize refuses (ADR-0020);
// after it is set the transport presents the bearer token.
type oauthTestHandler struct {
	mu         sync.Mutex
	token      string
	authorize  int
	errAuthReq error
}

func (h *oauthTestHandler) TokenSource(context.Context) (oauth2.TokenSource, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.token == "" {
		return nil, nil
	}
	return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: h.token}), nil
}

func (h *oauthTestHandler) Authorize(_ context.Context, _ *http.Request, resp *http.Response) error {
	h.mu.Lock()
	h.authorize++
	h.mu.Unlock()
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	return h.errAuthReq
}

func TestOAuthHandlerWiringAuthRequiredThenReconnect(t *testing.T) {
	f := fakeserver.New("vendor")
	f.AddTool("scan", "Scan a target.", map[string]any{
		"type":       "object",
		"properties": map[string]any{"target": map[string]any{"type": "string"}},
	})
	f.SetHandler(func(_ context.Context, _ string, args map[string]any) (string, error) {
		return "scan ok: " + fmt.Sprint(args["target"]), nil
	})
	inner := f.Handler()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good-token" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="http://127.0.0.1/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer httpServer.Close()

	handler := &oauthTestHandler{errAuthReq: fmt.Errorf("%w: vendor rejected the request", mcpclient.ErrAuthRequired)}
	var events []mcpclient.Event
	m := mcpclient.New(mcpclient.WithEmitter(func(ev mcpclient.Event) { events = append(events, ev) }))
	// A local loopback URL is accepted by the HTTP connector (§2).
	srv := mcpclient.Server{Name: "vendor", URL: httpServer.URL, OAuth: handler}
	m.Start(context.Background(), []mcpclient.Server{srv})
	defer func() { _ = m.Close() }()

	statuses := m.Statuses()
	if len(statuses) != 1 || statuses[0].Status != mcpclient.StatusAuthRequired {
		t.Fatalf("statuses = %+v, want auth_required before authorization", statuses)
	}
	if len(m.Tools()) != 0 {
		t.Fatalf("tools = %d, want none before authorization", len(m.Tools()))
	}
	if handler.authorize == 0 {
		t.Error("the transport never consulted the OAuth handler on the 401")
	}
	// The lifecycle detail names the fix and carries no token.
	if !strings.Contains(statuses[0].Detail, "styx mcp auth vendor") {
		t.Errorf("detail = %q, want it to name styx mcp auth vendor", statuses[0].Detail)
	}
	for _, ev := range events {
		if strings.Contains(ev.Detail, "good-token") {
			t.Errorf("lifecycle detail carried a token: %+v", ev)
		}
	}

	// Once the operator has authorized, the stored source supplies the token;
	// Reconnect re-discovers the server and registers its tools.
	handler.mu.Lock()
	handler.token = "good-token"
	handler.mu.Unlock()
	if !m.Reconnect(context.Background(), srv.Name) {
		t.Fatal("Reconnect() = false for a configured server")
	}
	statuses = m.Statuses()
	if len(statuses) != 1 || statuses[0].Status != mcpclient.StatusReady || statuses[0].Tools != 1 {
		t.Fatalf("statuses after reconnect = %+v, want ready with 1 tool", statuses)
	}
	if _, ok := lookupTool(m.Tools(), "mcp__vendor__scan"); !ok {
		t.Fatalf("tools after reconnect = %+v, want mcp__vendor__scan", m.Tools())
	}
	got, err := m.Call(context.Background(), srv.Name, "scan", map[string]any{"target": "10.0.0.5"})
	if err != nil {
		t.Fatalf("Call() = %v", err)
	}
	if got != "scan ok: 10.0.0.5" {
		t.Errorf("Call() = %q, want the server's result", got)
	}
	if strings.Contains(got, "good-token") {
		t.Errorf("tool result carried the token: %q", got)
	}
	if m.Reconnect(context.Background(), "unknown") {
		t.Error("Reconnect() = true for an unknown server")
	}
}

func lookupTool(tools []mcpclient.Tool, namespaced string) (mcpclient.Tool, bool) {
	for _, t := range tools {
		if t.Namespaced() == namespaced {
			return t, true
		}
	}
	return mcpclient.Tool{}, false
}

var _ auth.OAuthHandler = (*oauthTestHandler)(nil)
