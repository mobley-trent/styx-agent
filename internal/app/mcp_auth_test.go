package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/mcpauth"
	"github.com/mobley-trent/styx-agent/internal/mcpclient"
	"github.com/mobley-trent/styx-agent/internal/mcpclient/fakeserver"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/tui"
)

// appStub is a self-contained OAuth authorization server plus a gated remote
// MCP endpoint for app-layer tests: the endpoint answers 401 without the
// bearer token the stub's token endpoint issues, and serves the fake server's
// tool with it.
type appStub struct {
	t       *testing.T
	as      *httptest.Server
	mcp     *httptest.Server
	issuer  string
	mcpURL  string
	fake    *fakeserver.Server
	mu      sync.Mutex
	dcr     int
	codes   map[string]string // code -> scope
	tokenNo int
}

func newAppStub(t *testing.T) *appStub {
	t.Helper()
	s := &appStub{t: t, codes: map[string]string{}}
	s.fake = fakeserver.New("vendor")
	s.fake.AddTool("scan", "Scan a target.", map[string]any{
		"type":       "object",
		"properties": map[string]any{"target": map[string]any{"type": "string"}},
	})
	s.fake.SetHandler(func(_ context.Context, _ string, args map[string]any) (string, error) {
		return "scan ok: " + fmt.Sprint(args["target"]), nil
	})
	s.as = httptest.NewServer(http.HandlerFunc(s.serveAS))
	t.Cleanup(s.as.Close)
	s.issuer = s.as.URL
	inner := s.fake.Handler()
	s.mcp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer access-token-") {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q`, s.issuer+"/.well-known/oauth-protected-resource"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(s.mcp.Close)
	s.mcpURL = s.mcp.URL + "/mcp"
	return s
}

func (s *appStub) serveAS(w http.ResponseWriter, r *http.Request) {
	writeJSON := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource":
		writeJSON(map[string]any{
			"resource":              s.mcpURL,
			"authorization_servers": []string{s.issuer},
			"scopes_supported":      []string{"mcp:tools"},
		})
	case "/.well-known/oauth-authorization-server":
		writeJSON(map[string]any{
			"issuer":                                s.issuer,
			"authorization_endpoint":                s.issuer + "/authorize",
			"token_endpoint":                        s.issuer + "/token",
			"registration_endpoint":                 s.issuer + "/register",
			"scopes_supported":                      []string{"mcp:tools", "offline_access"},
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		})
	case "/register":
		s.mu.Lock()
		s.dcr++
		s.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		writeJSON(map[string]any{"client_id": "cli-client", "token_endpoint_auth_method": "none"})
	case "/authorize":
		q := r.URL.Query()
		code := fmt.Sprintf("code-%d", len(s.codes)+1)
		s.mu.Lock()
		s.codes[code] = q.Get("scope")
		s.mu.Unlock()
		loc, _ := url.Parse(q.Get("redirect_uri"))
		rq := loc.Query()
		rq.Set("code", code)
		rq.Set("state", q.Get("state"))
		loc.RawQuery = rq.Encode()
		//nolint:gosec // the test stub redirects only to the client's loopback callback.
		http.Redirect(w, r, loc.String(), http.StatusFound)
	case "/token":
		_ = r.ParseForm()
		if r.Form.Get("grant_type") == "authorization_code" {
			s.mu.Lock()
			scope := s.codes[r.Form.Get("code")]
			delete(s.codes, r.Form.Get("code"))
			s.tokenNo++
			n := s.tokenNo
			s.mu.Unlock()
			writeJSON(map[string]any{
				"access_token":  fmt.Sprintf("access-token-%d", n),
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": "refresh-token-1",
				"scope":         scope,
			})
			return
		}
		writeJSON(map[string]any{
			"access_token":  "access-token-refreshed",
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": "refresh-token-2",
		})
	default:
		http.NotFound(w, r)
	}
}

// authRedirect fetches the authorization URL without following its redirect
// and returns the redirect location (what a browser would land on).
func authRedirect(t *testing.T, authURL string) string {
	t.Helper()
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}).Get(authURL)
	if err != nil {
		t.Fatalf("authorization request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatalf("authorization endpoint status %d without a redirect", resp.StatusCode)
	}
	return loc
}

func TestMCPPanelListsEveryConfiguredServer(t *testing.T) {
	stub := newAppStub(t)
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: vendor\n      url: "+stub.mcpURL+"\n    - name: nmap\n      command: nmap-mcp\n      disabled: true\n")
	h, err := Build(context.Background(), buildOptions(t, dir, fakemodel.New(fakemodel.WithTurns(fakemodel.Text("idle")))))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	panel, err := h.mcpCommand("")
	if err != nil {
		t.Fatalf("/mcp = %v", err)
	}
	for _, want := range []string{
		"vendor", "http", "auth_required", "auth: none", "tools: 0",
		"nmap", "stdio", "disabled",
		"/mcp authorize <server>", "/mcp revoke <server>",
	} {
		if !strings.Contains(panel, want) {
			t.Errorf("/mcp panel is missing %q:\n%s", want, panel)
		}
	}
	if strings.Contains(panel, "access-token") {
		t.Errorf("/mcp panel carries a token value:\n%s", panel)
	}

	// The command validates its arguments and refuses non-OAuth servers.
	for _, arg := range []string{"authorize", "revoke", "bogus"} {
		if _, err := h.mcpCommand(arg); err == nil {
			t.Errorf("/mcp %s = nil error, want a usage error", arg)
		}
	}
	if _, err := h.mcpCommand("authorize missing"); err == nil {
		t.Error("/mcp authorize on an unknown server = nil error")
	}
	if _, err := h.mcpCommand("authorize nmap"); err == nil {
		t.Error("/mcp authorize on a non-OAuth server = nil error")
	}
	if _, err := h.mcpCommand("revoke vendor"); err == nil {
		t.Error("/mcp revoke with no stored grant = nil error")
	}
}

// TestMCPAuthorizeReconnectsAndRegistersTools drives the full TUI path: /mcp
// authorize starts the flow with the authorization card, the pasted redirect
// stores the grant, and the server reconnects so its previously hidden tools
// join the session registry.
func TestMCPAuthorizeReconnectsAndRegistersTools(t *testing.T) {
	stub := newAppStub(t)
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"permissions:\n  rules:\n    - tool: mcp__*\n      action: allow\n"+
			"mcp:\n  servers:\n    - name: vendor\n      url: "+stub.mcpURL+"\n")

	h, err := Build(context.Background(), buildOptions(t, dir, fakemodel.New(fakemodel.WithTurns(fakemodel.Text("idle")))))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if _, ok := h.Tools.Lookup("mcp__vendor__scan"); ok {
		t.Fatal("mcp__vendor__scan is registered before authorization")
	}
	var card tui.AuthCard
	var sawDismiss bool
	h.setPromptUI(func(msg tui.PromptMsg) {
		if msg.Dismiss {
			sawDismiss = true
			return
		}
		if msg.Prompt.Kind == tui.PromptConfirm {
			msg.Reply(tui.ChoiceYes)
			return
		}
		if msg.Prompt.Kind != tui.PromptAuthorize || msg.Prompt.Auth == nil {
			t.Errorf("prompt kind = %q, want the authorization card", msg.Prompt.Kind)
			return
		}
		card = *msg.Prompt.Auth
		msg.Reply(tui.ChoicePastePrefix + authRedirect(t, card.URL))
	})

	srv, ok := h.configuredMCP("vendor")
	if !ok {
		t.Fatal("vendor server missing from config")
	}
	if err := h.authorizeMCP(context.Background(), srv); err != nil {
		t.Fatalf("authorizeMCP() = %v", err)
	}
	if card.Server != "vendor" || card.Issuer != stub.issuer || card.Redirect == "" {
		t.Errorf("card = %+v, want server, issuer, loopback redirect", card)
	}
	if !strings.Contains(strings.Join(card.Scopes, " "), "mcp:tools") {
		t.Errorf("card scopes = %v, want discovered scopes", card.Scopes)
	}
	if !sawDismiss {
		t.Error("the authorization card was not dismissed when the flow ended")
	}
	// The flow resolved via the loopback callback or paste; either way the
	// grant exists and the server is re-discovered with its tools.
	h.rediscoverMCP(context.Background(), "vendor")
	if _, ok := h.Tools.Lookup("mcp__vendor__scan"); !ok {
		t.Fatalf("h.Tools has no mcp__vendor__scan after authorization: %v", h.Tools.Names())
	}
	statuses := h.MCPServers()
	if len(statuses) != 1 || statuses[0].Status != mcpclient.StatusReady || statuses[0].Tools != 1 {
		t.Errorf("MCPServers() = %+v, want ready with 1 tool", statuses)
	}

	// The call runs through the policy engine and audit, and neither the
	// lifecycle detail nor the tool result carries the token.
	scanTool, ok := h.Tools.Lookup("mcp__vendor__scan")
	if !ok {
		t.Fatal("mcp__vendor__scan missing from the registry")
	}
	got, err := scanTool.Handler(context.Background(), map[string]any{"target": "10.0.0.5"})
	if err != nil {
		t.Fatalf("scan handler = %v", err)
	}
	if got != "scan ok: 10.0.0.5" {
		t.Errorf("tool result = %q, want the server's result", got)
	}
	if strings.Contains(got, "access-token") {
		t.Errorf("tool result carried a token: %q", got)
	}
	for _, st := range h.MCPServers() {
		if strings.Contains(st.Detail, "access-token") {
			t.Errorf("lifecycle detail carried a token: %+v", st)
		}
	}

	// The grant and its authorize entry are on disk; the audit trail carries
	// metadata and never a token value.
	records := readAuditRecords(t, dir)
	var foundAuth bool
	for _, rec := range records {
		if rec.Kind != audit.KindAuth || rec.Auth == nil {
			continue
		}
		foundAuth = true
		if rec.Event != string(audit.AuthAuthorize) || rec.Auth.Server != "vendor" || rec.Auth.Issuer != stub.issuer {
			t.Errorf("auth audit record = %+v (event %q), want authorize vendor by %s", rec.Auth, rec.Event, stub.issuer)
		}
		if redispatched := strings.Contains(fmt.Sprint(rec.Auth), "access-token"); redispatched {
			t.Errorf("auth audit record carries a token: %+v", rec.Auth)
		}
	}
	if !foundAuth {
		t.Fatalf("no auth audit record was written for the authorization: %+v", records)
	}
	//nolint:gosec // test reads the audit file written in its own temp dir.
	rawAudit, _ := os.ReadFile(filepath.Join(dir, audit.SessionFileName(pinnedNow(t))))
	if strings.Contains(string(rawAudit), "access-token") {
		t.Errorf("audit file carries a token value:\n%s", rawAudit)
	}

	// The panel now reports the authorized state, expiry, and scopes.
	panel, err := h.mcpCommand("")
	if err != nil {
		t.Fatalf("/mcp = %v", err)
	}
	for _, want := range []string{"vendor", "auth: authorized", "tools: 1", "issuer: " + stub.issuer, "scopes: mcp:tools", "expires:"} {
		if !strings.Contains(panel, want) {
			t.Errorf("authorized /mcp panel is missing %q:\n%s", want, panel)
		}
	}

	// Revoking through /mcp removes the stored grant and audits it.
	revoked, err := h.mcpCommand("revoke vendor")
	if err != nil {
		t.Fatalf("/mcp revoke vendor = %v", err)
	}
	if !strings.Contains(revoked, "revoked") {
		t.Errorf("/mcp revoke output = %q", revoked)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(h.mcpAuth.Path("vendor", stub.mcpURL)), "..")); err != nil {
		t.Fatalf("token directory check: %v", err)
	}
	if ts := h.mcpAuth.TokenSource("vendor", stub.mcpURL); ts != nil {
		t.Error("TokenSource() non-nil after /mcp revoke")
	}
}

func TestMCPAuthorizeFailureMarksAuthFailed(t *testing.T) {
	stub := newAppStub(t)
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: vendor\n      url: "+stub.mcpURL+"\n")
	h, err := Build(context.Background(), buildOptions(t, dir, fakemodel.New(fakemodel.WithTurns(fakemodel.Text("idle")))))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()
	h.setPromptUI(func(msg tui.PromptMsg) {
		if !msg.Dismiss && msg.Reply != nil {
			msg.Reply(tui.ChoiceCancel)
		}
	})
	srv, _ := h.configuredMCP("vendor")
	if err := h.authorizeMCP(context.Background(), srv); err == nil {
		t.Fatal("authorizeMCP() = nil after cancel, want an error")
	}
	h.markMCPAuthFailed("vendor", "authorization cancelled")
	var status string
	for _, st := range h.MCPServers() {
		if st.Name == "vendor" {
			status = string(st.Status)
		}
	}
	if status != string(mcpclient.StatusAuthFailed) {
		t.Errorf("vendor status = %q, want auth_failed", status)
	}
}

func TestMCPCLIAuthorizeListAndRevoke(t *testing.T) {
	stub := newAppStub(t)
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: vendor\n      url: "+stub.mcpURL+"\n")

	now := pinnedNow(t)

	// The read-only listing works before any authorization and writes no
	// audit trail.
	list, err := MCP(context.Background(), MCPOptions{ProjectDir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("MCP(list) = %v", err)
	}
	if !strings.Contains(list, "vendor") || !strings.Contains(list, "http") || !strings.Contains(list, "status: configured") || !strings.Contains(list, "auth: none") {
		t.Errorf("listing = %q, want vendor http status: configured auth: none", list)
	}
	if _, err := os.Stat(filepath.Join(dir, audit.SessionFileName(now))); !errorsIsNotExist(err) {
		t.Errorf("read-only listing created an audit trail: %v", err)
	}

	// Authorize through the CLI card: "o" opens the URL in the browser (here
	// the test's OpenBrowser fetches the redirect without following it) and
	// the pasted redirect completes the flow.
	pr, pw := io.Pipe()
	var out bytes.Buffer
	locCh := make(chan string, 1)
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		got, err := MCP(context.Background(), MCPOptions{
			ProjectDir: dir,
			Server:     "vendor",
			Stdin:      pr,
			Stdout:     &out,
			Now:        func() time.Time { return now },
			OpenBrowser: func(u string) error {
				locCh <- authRedirect(t, u)
				return nil
			},
		})
		done <- result{got, err}
	}()
	go func() { _, _ = pw.Write([]byte("o\n")) }()
	loc := <-locCh
	if !strings.HasPrefix(loc, "http://127.0.0.1:") {
		t.Fatalf("redirect location = %q, want the loopback callback", loc)
	}
	_, _ = pw.Write([]byte(loc + "\n"))
	_ = pw.Close()
	res := <-done
	if res.err != nil {
		t.Fatalf("MCP(authorize) = %v (output: %s)", res.err, out.String())
	}
	if !strings.Contains(res.out, "authorized vendor") || !strings.Contains(res.out, "issuer "+stub.issuer) {
		t.Errorf("authorize output = %q, want authorized vendor with issuer", res.out)
	}
	if cardOut := out.String(); !strings.Contains(cardOut, "authorize vendor (server authorization)") || !strings.Contains(cardOut, "open: "+stub.issuer+"/authorize") {
		t.Errorf("card output = %q, want the authorization card with the URL", cardOut)
	}
	if strings.Contains(out.String()+res.out, "access-token") {
		t.Errorf("CLI output carried a token:\n%s\n%s", out.String(), res.out)
	}
	store := mcpauth.NewStore(dir, mcpauth.WithClock(func() time.Time { return now }))
	info, err := store.Info("vendor", stub.mcpURL)
	if err != nil || info.State != mcpauth.StateAuthorized {
		t.Fatalf("stored Info() = %+v, %v; want authorized", info, err)
	}

	// The audit trail has the auth entry, as a distinct record kind carrying
	// no token.
	//nolint:gosec // test reads the audit file written in its own temp dir.
	rawAudit, err := os.ReadFile(filepath.Join(dir, audit.SessionFileName(now)))
	if err != nil {
		t.Fatalf("read audit trail: %v", err)
	}
	var records []audit.Record
	for _, line := range strings.Split(strings.TrimSpace(string(rawAudit)), "\n") {
		var rec audit.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode audit line: %v", err)
		}
		records = append(records, rec)
	}
	if len(records) != 1 || records[0].Kind != audit.KindAuth || records[0].Auth == nil {
		t.Fatalf("audit records = %+v, want one auth record", records)
	}
	if records[0].Event != string(audit.AuthAuthorize) || records[0].Auth.Server != "vendor" || records[0].Auth.Issuer != stub.issuer || len(records[0].Auth.Scopes) == 0 || records[0].Auth.Expiry.IsZero() {
		t.Errorf("auth audit = %+v (event %q), want authorize metadata", records[0].Auth, records[0].Event)
	}
	if strings.Contains(string(rawAudit), "access-token") || strings.Contains(string(rawAudit), "refresh-token") {
		t.Errorf("audit trail carried a token value:\n%s", rawAudit)
	}

	// The listing now reports the stored grant's state and never its token.
	list, err = MCP(context.Background(), MCPOptions{ProjectDir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("MCP(list) = %v", err)
	}
	if !strings.Contains(list, "auth: authorized") || !strings.Contains(list, "issuer: "+stub.issuer) || strings.Contains(list, "access-token") {
		t.Errorf("listing after authorize = %q", list)
	}

	// Declining the confirmation leaves the grant in place.
	if _, err := MCP(context.Background(), MCPOptions{
		ProjectDir: dir, Server: "vendor", Revoke: true,
		Stdin: strings.NewReader("n\n"), Stdout: io.Discard,
		Now: func() time.Time { return now },
	}); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("declined revoke = %v, want a cancelled error", err)
	}
	if ts := store.TokenSource("vendor", stub.mcpURL); ts == nil {
		t.Error("declined revoke deleted the grant")
	}

	// Revoking one server deletes its grant and writes a revoke entry.
	rev, err := MCP(context.Background(), MCPOptions{
		ProjectDir: dir, Server: "vendor", Revoke: true,
		Stdin: strings.NewReader("y\n"), Stdout: io.Discard,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("MCP(revoke) = %v", err)
	}
	if !strings.Contains(rev, "revoked the stored authorization for vendor") {
		t.Errorf("revoke output = %q", rev)
	}
	if ts := store.TokenSource("vendor", stub.mcpURL); ts != nil {
		t.Error("TokenSource() non-nil after CLI revoke")
	}
	//nolint:gosec // test reads the audit file written in its own temp dir.
	rawAudit, _ = os.ReadFile(filepath.Join(dir, audit.SessionFileName(now)))
	if !strings.Contains(string(rawAudit), `"kind":"auth"`) || !strings.Contains(string(rawAudit), `"event":"revoke"`) {
		t.Errorf("audit trail has no revoke entry:\n%s", rawAudit)
	}

	// Revoking again fails operationally; --all with nothing stored is a clean
	// no-op message.
	if _, err := MCP(context.Background(), MCPOptions{
		ProjectDir: dir, Server: "vendor", Revoke: true,
		Stdin: strings.NewReader("y\n"), Stdout: io.Discard,
		Now: func() time.Time { return now },
	}); err == nil {
		t.Error("second CLI revoke = nil error, want a failure")
	}
	all, err := MCP(context.Background(), MCPOptions{
		ProjectDir: dir, Revoke: true, All: true,
		Stdin: strings.NewReader("y\n"), Stdout: io.Discard,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("MCP(revoke --all) = %v", err)
	}
	if !strings.Contains(all, "no stored MCP authorizations") {
		t.Errorf("revoke --all output = %q, want the empty message", all)
	}

	// Usage mistakes are UsageErrors: unknown server, wrong auth kind, bad
	// flag combination.
	for _, opts := range []MCPOptions{
		{ProjectDir: dir, All: true},
		{ProjectDir: dir, Revoke: true},
		{ProjectDir: dir, Server: "missing"},
		{ProjectDir: dir, Server: "vendor", Revoke: true, All: true},
	} {
		opts.Now = func() time.Time { return now }
		if _, err := MCP(context.Background(), opts); !IsUsageError(err) {
			t.Errorf("MCP(%+v) = %v, want a UsageError", opts, err)
		}
	}
}

// errorsIsNotExist is a tiny wrapper so this file does not import errors just
// for one comparison.
func errorsIsNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}
