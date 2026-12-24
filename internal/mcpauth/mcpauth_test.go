package mcpauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	"github.com/mobley-trent/styx-agent/internal/mcpclient"
)

// stubCode is one issued authorization code and its PKCE challenge.
type stubCode struct {
	challenge string
	redirect  string
	clientID  string
	scope     string
}

// stubAS is a minimal OAuth authorization server for tests: resource and
// authorization-server metadata, dynamic client registration, an authorize
// endpoint that redirects with a code, and a token endpoint that verifies PKCE
// and issues or refreshes tokens. It never hands out a token to the test
// directly except by asserting on the stored file.
type stubAS struct {
	t       *testing.T
	server  *httptest.Server
	mcp     *httptest.Server
	issuer  string
	mcpURL  string
	offline bool

	mu               sync.Mutex
	dcrCalls         int
	dcrMeta          map[string]any
	codes            map[string]*stubCode
	lastClientID     string
	refreshCalls     int
	codeExchanges    int
	rejectsRefresh   bool
	nextToken        int
	refreshToken     string
	expiresIn        int
	renewedExpiresIn int
}

func newStubAS(t *testing.T) *stubAS {
	t.Helper()
	as := &stubAS{
		t:                t,
		codes:            map[string]*stubCode{},
		refreshToken:     "refresh-token-1",
		expiresIn:        3600,
		renewedExpiresIn: 10 * 24 * 3600,
	}
	as.server = httptest.NewServer(http.HandlerFunc(as.serveAS))
	t.Cleanup(as.server.Close)
	as.issuer = as.server.URL
	as.mcp = httptest.NewServer(http.HandlerFunc(as.serveMCP))
	t.Cleanup(as.mcp.Close)
	as.mcpURL = as.mcp.URL + "/mcp"
	return as
}

func (a *stubAS) serveMCP(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	metaURL := a.issuer + "/.well-known/oauth-protected-resource"
	a.mu.Unlock()
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q`, metaURL))
	w.WriteHeader(http.StatusUnauthorized)
}

func (a *stubAS) serveAS(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource", "/mcp/.well-known/oauth-protected-resource":
		scopes := []string{"mcp:tools"}
		if a.offline {
			scopes = append(scopes, "offline_access")
		}
		writeJSON(w, map[string]any{
			"resource":              a.mcpURL,
			"authorization_servers": []string{a.issuer},
			"scopes_supported":      scopes,
		})
	case "/.well-known/oauth-authorization-server":
		scopes := []string{"mcp:tools"}
		if a.offline {
			scopes = append(scopes, "offline_access")
		}
		writeJSON(w, map[string]any{
			"issuer":                                a.issuer,
			"authorization_endpoint":                a.issuer + "/authorize",
			"token_endpoint":                        a.issuer + "/token",
			"registration_endpoint":                 a.issuer + "/register",
			"scopes_supported":                      scopes,
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		})
	case "/register":
		var meta map[string]any
		_ = json.NewDecoder(r.Body).Decode(&meta)
		a.mu.Lock()
		a.dcrCalls++
		a.dcrMeta = meta
		a.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]any{
			"client_id":                  "dcr-client-1",
			"redirect_uris":              meta["redirect_uris"],
			"token_endpoint_auth_method": "none",
		})
	case "/authorize":
		q := r.URL.Query()
		if q.Get("response_type") != "code" || q.Get("client_id") == "" || q.Get("redirect_uri") == "" {
			http.Error(w, "bad authorization request", http.StatusBadRequest)
			return
		}
		if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
			http.Error(w, "PKCE S256 required", http.StatusBadRequest)
			return
		}
		code := fmt.Sprintf("code-%d", len(a.codes)+1)
		a.mu.Lock()
		a.codes[code] = &stubCode{
			challenge: q.Get("code_challenge"),
			redirect:  q.Get("redirect_uri"),
			clientID:  q.Get("client_id"),
			scope:     q.Get("scope"),
		}
		a.lastClientID = q.Get("client_id")
		a.mu.Unlock()
		loc, _ := url.Parse(q.Get("redirect_uri"))
		rq := loc.Query()
		rq.Set("code", code)
		rq.Set("state", q.Get("state"))
		loc.RawQuery = rq.Encode()
		//nolint:gosec // the test stub redirects only to the client's loopback callback.
		http.Redirect(w, r, loc.String(), http.StatusFound)
	case "/token":
		a.serveToken(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (a *stubAS) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		code := r.Form.Get("code")
		a.mu.Lock()
		c, ok := a.codes[code]
		delete(a.codes, code)
		a.mu.Unlock()
		if !ok {
			writeOAuthError(w, "invalid_grant", "unknown code")
			return
		}
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		got := base64.RawURLEncoding.EncodeToString(sum[:])
		if got != c.challenge {
			writeOAuthError(w, "invalid_grant", "PKCE verifier mismatch")
			return
		}
		if r.Form.Get("redirect_uri") != c.redirect {
			writeOAuthError(w, "invalid_grant", "redirect_uri mismatch")
			return
		}
		a.mu.Lock()
		a.codeExchanges++
		access := a.mintLocked()
		refresh := a.refreshToken
		a.mu.Unlock()
		writeJSON(w, map[string]any{
			"access_token":  access,
			"token_type":    "Bearer",
			"expires_in":    a.expiresIn,
			"refresh_token": refresh,
			"scope":         c.scope,
		})
	case "refresh_token":
		rt := r.Form.Get("refresh_token")
		a.mu.Lock()
		if a.rejectsRefresh {
			a.mu.Unlock()
			writeOAuthError(w, "invalid_grant", "refresh refused")
			return
		}
		if rt != a.refreshToken {
			a.mu.Unlock()
			writeOAuthError(w, "invalid_grant", "stale refresh token")
			return
		}
		a.refreshCalls++
		a.refreshToken = fmt.Sprintf("refresh-token-%d", a.refreshCalls+1)
		access := a.mintLocked()
		refresh := a.refreshToken
		a.mu.Unlock()
		writeJSON(w, map[string]any{
			"access_token":  access,
			"token_type":    "Bearer",
			"expires_in":    a.renewedExpiresIn,
			"refresh_token": refresh,
		})
	default:
		writeOAuthError(w, "unsupported_grant_type", "")
	}
}

// mintLocked issues the next access token; the caller holds a.mu.
func (a *stubAS) mintLocked() string {
	a.nextToken++
	return fmt.Sprintf("access-token-%d", a.nextToken)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

// pasteCard is a CardUI that answers with a pasted redirect URL obtained by
// requesting the authorization URL without following its redirect, or with a
// fixed action. It records the card for assertions.
type pasteCard struct {
	t           *testing.T
	card        Card
	action      *Action
	tamperState bool
	noAnswer    bool
	closed      bool
}

func (c *pasteCard) Show(card Card) (<-chan Action, func(), error) {
	c.card = card
	actions := make(chan Action, 1)
	closeFn := func() { c.closed = true }
	switch {
	case c.noAnswer:
		return actions, closeFn, nil
	case c.action != nil:
		actions <- *c.action
		return actions, closeFn, nil
	}
	actions <- Action{Kind: ActionPaste, URL: redirectFor(c.t, card.URL, c.tamperState)}
	return actions, closeFn, nil
}

// redirectFor performs the authorization request at authURL without following
// its redirect and returns the redirect location; tamper replaces the state.
func redirectFor(t *testing.T, authURL string, tamper bool) string {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatalf("authorize request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if loc == "" {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("authorize status %d without Location: %s", resp.StatusCode, b)
	}
	if tamper {
		u, err := url.Parse(loc)
		if err != nil {
			t.Fatalf("parse redirect: %v", err)
		}
		q := u.Query()
		q.Set("state", "tampered-state")
		u.RawQuery = q.Encode()
		loc = u.String()
	}
	return loc
}

// loopbackCard follows the authorization URL and lets the browser land on the
// loopback callback, exercising the listener path instead of a paste.
type loopbackCard struct {
	t    *testing.T
	card Card
}

func (c *loopbackCard) Show(card Card) (<-chan Action, func(), error) {
	c.card = card
	actions := make(chan Action)
	go func() {
		loc := redirectFor(c.t, card.URL, false)
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get(loc)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
	return actions, func() {}, nil
}

// auditLog collects auth entries passed to the store's audit hook.
type auditLog struct {
	mu      sync.Mutex
	entries []audit.AuthEntry
	fail    error
}

func (l *auditLog) record(e audit.AuthEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return l.fail
	}
	l.entries = append(l.entries, e)
	return nil
}

func (l *auditLog) snapshot() []audit.AuthEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]audit.AuthEntry(nil), l.entries...)
}

// fixture is one test store rooted in a temporary XDG_DATA_HOME.
type fixture struct {
	as      *stubAS
	project string
	root    string
	nowMu   sync.Mutex
	now     time.Time
	audit   *auditLog
	store   *Store
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dataHome)
	project := t.TempDir()
	now := time.Now()
	f := &fixture{
		as:      newStubAS(t),
		project: project,
		root:    filepath.Join(dataHome, "styx", "mcp"),
		now:     now,
		audit:   &auditLog{},
	}
	f.store = f.newStore()
	return f
}

func (f *fixture) clock() time.Time {
	f.nowMu.Lock()
	defer f.nowMu.Unlock()
	return f.now
}

func (f *fixture) advance(d time.Duration) {
	f.nowMu.Lock()
	f.now = f.now.Add(d)
	f.nowMu.Unlock()
}

func (f *fixture) newStore(opts ...StoreOption) *Store {
	base := []StoreOption{mcpauthClock(f.clock), WithAudit(f.audit.record)}
	return NewStore(f.project, append(base, opts...)...)
}

// mcpauthClock adapts the fixture clock to WithClock.
func mcpauthClock(now func() time.Time) StoreOption { return WithClock(now) }

func (f *fixture) flow(card CardUI, server, clientID string, window time.Duration) *Flow {
	return &Flow{
		Store:    f.store,
		Server:   server,
		URL:      f.as.mcpURL,
		ClientID: clientID,
		Card:     card,
		Window:   window,
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	//nolint:gosec // test reads the token file under its own temp dir.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func TestAuthorizeStoresGrantAndAudits(t *testing.T) {
	f := newFixture(t)
	f.as.offline = true
	card := &pasteCard{t: t}
	if err := f.flow(card, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize() = %v", err)
	}

	// DCR happened once, with a loopback 127.0.0.1 redirect and no secret.
	if f.as.dcrCalls != 1 {
		t.Fatalf("DCR calls = %d, want 1", f.as.dcrCalls)
	}
	redirects, _ := f.as.dcrMeta["redirect_uris"].([]any)
	if len(redirects) != 1 || !strings.HasPrefix(redirects[0].(string), "http://127.0.0.1:") {
		t.Errorf("registered redirect_uris = %v, want one loopback 127.0.0.1 URL", f.as.dcrMeta["redirect_uris"])
	}
	if got := f.as.dcrMeta["token_endpoint_auth_method"]; got != "none" {
		t.Errorf("token_endpoint_auth_method = %v, want none", got)
	}
	if !strings.HasPrefix(card.card.Redirect, "http://127.0.0.1:") {
		t.Errorf("card redirect = %q, want loopback 127.0.0.1", card.card.Redirect)
	}
	if card.card.Server != "vendor" || card.card.Issuer != f.as.issuer || card.card.Endpoint != f.as.mcpURL {
		t.Errorf("card = %+v, want server/issuer/endpoint filled", card.card)
	}
	if !contains(card.card.Scopes, "mcp:tools") || !contains(card.card.Scopes, "offline_access") {
		t.Errorf("card scopes = %v, want mcp:tools and offline_access (advertised)", card.card.Scopes)
	}
	if card.card.Deadline.IsZero() {
		t.Error("card deadline is zero, want the five-minute window")
	}
	if !card.closed {
		t.Error("the card was not closed when the flow ended")
	}

	// The stored grant is at the documented path, mode 0600, with the token
	// set, issuer, granted scopes, expiry, and DCR client credentials.
	path := f.store.Path("vendor", f.as.mcpURL)
	if !strings.HasPrefix(path, filepath.Join(f.root, ProjectComponent(f.project))+"") {
		t.Errorf("token path %q is not under the project's store directory", path)
	}
	if filepath.Base(path) != "token.json" || filepath.Base(filepath.Dir(path)) == "" ||
		!strings.HasPrefix(filepath.Base(filepath.Dir(path)), "vendor-") {
		t.Errorf("token path = %q, want .../vendor-<hash>/token.json", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat token: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("token mode = %o, want 600", perm)
	}
	if dirInfo, err := os.Stat(filepath.Dir(path)); err == nil {
		if perm := dirInfo.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("token dir mode = %o, want no group/other access", perm)
		}
	}
	var stored map[string]any
	if err := json.Unmarshal(readFile(t, path), &stored); err != nil {
		t.Fatalf("decode token file: %v", err)
	}
	if stored["access_token"] != "access-token-1" || stored["refresh_token"] != "refresh-token-1" {
		t.Errorf("stored token = %v, want the issued token set", stored)
	}
	if stored["client_id"] != "dcr-client-1" {
		t.Errorf("stored client_id = %v, want the DCR client id", stored["client_id"])
	}
	if stored["issuer"] != f.as.issuer {
		t.Errorf("stored issuer = %v, want %q", stored["issuer"], f.as.issuer)
	}
	if stored["token_endpoint"] != f.as.issuer+"/token" {
		t.Errorf("stored token_endpoint = %v, want %q", stored["token_endpoint"], f.as.issuer+"/token")
	}

	// The audit trail has one authorize entry carrying metadata, no token.
	entries := f.audit.snapshot()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Action != audit.AuthAuthorize || entry.Server != "vendor" || entry.Issuer != f.as.issuer {
		t.Errorf("audit entry = %+v, want authorize for vendor by %s", entry, f.as.issuer)
	}
	if !contains(entry.Scopes, "mcp:tools") || !contains(entry.Scopes, "offline_access") {
		t.Errorf("audit scopes = %v, want granted scopes including offline_access", entry.Scopes)
	}
	if entry.Expiry.IsZero() {
		t.Error("audit expiry is zero, want the token's expiry")
	}
	encodedAudit, _ := json.Marshal(entries)
	if strings.Contains(string(encodedAudit), "access-token") || strings.Contains(string(encodedAudit), "refresh-token") {
		t.Errorf("audit entry carries a token value: %s", encodedAudit)
	}

	// Info and the token source hand out metadata and a token, never the token
	// in Info.
	infoOut, err := f.store.Info("vendor", f.as.mcpURL)
	if err != nil {
		t.Fatalf("Info() = %v", err)
	}
	if infoOut.State != StateAuthorized || infoOut.Issuer != f.as.issuer || infoOut.Path != path || infoOut.Expiry.IsZero() {
		t.Errorf("Info() = %+v, want authorized metadata", infoOut)
	}
	encodedInfo, _ := json.Marshal(infoOut)
	if strings.Contains(string(encodedInfo), "access-token") || strings.Contains(string(encodedInfo), "refresh-token") {
		t.Errorf("Info carries a token value: %s", encodedInfo)
	}
	ts := f.store.TokenSource("vendor", f.as.mcpURL)
	if ts == nil {
		t.Fatal("TokenSource() = nil after authorization")
	}
	tok, err := ts.Token()
	if err != nil || tok.AccessToken != "access-token-1" {
		t.Fatalf("Token() = %v, %v; want the stored access token", tok, err)
	}

	// A second flow reuses the stored client registration instead of
	// registering a duplicate.
	card2 := &pasteCard{t: t}
	if err := f.flow(card2, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("second Authorize() = %v", err)
	}
	if f.as.dcrCalls != 1 {
		t.Errorf("DCR calls after second flow = %d, want 1 (reused client)", f.as.dcrCalls)
	}
	if f.as.lastClientID != "dcr-client-1" {
		t.Errorf("second flow client_id = %q, want the stored DCR client", f.as.lastClientID)
	}
}

func TestAuthorizePreregisteredClientAndScopesWithoutOffline(t *testing.T) {
	f := newFixture(t)
	f.as.offline = false
	card := &pasteCard{t: t}
	if err := f.flow(card, "vendor", "prereg-client", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize() = %v", err)
	}
	if f.as.dcrCalls != 0 {
		t.Errorf("DCR calls = %d, want 0 when client_id is preregistered", f.as.dcrCalls)
	}
	if f.as.lastClientID != "prereg-client" {
		t.Errorf("authorize client_id = %q, want prereg-client", f.as.lastClientID)
	}
	if contains(card.card.Scopes, "offline_access") {
		t.Errorf("card scopes = %v, want no offline_access when the AS does not advertise it", card.card.Scopes)
	}
	var stored map[string]any
	if err := json.Unmarshal(readFile(t, f.store.Path("vendor", f.as.mcpURL)), &stored); err != nil {
		t.Fatalf("decode token file: %v", err)
	}
	scopes, _ := stored["scopes"].([]any)
	for _, s := range scopes {
		if s == "offline_access" {
			t.Errorf("stored scopes = %v, want no offline_access", scopes)
		}
	}
	if stored["client_id"] != "prereg-client" {
		t.Errorf("stored client_id = %v, want prereg-client", stored["client_id"])
	}
	if stored["client_secret"] != nil {
		t.Errorf("stored client_secret = %v, want none", stored["client_secret"])
	}
}

func TestAuthorizeLoopbackCallbackPath(t *testing.T) {
	f := newFixture(t)
	f.as.offline = true
	card := &loopbackCard{t: t}
	if err := f.flow(card, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize() = %v", err)
	}
	if !strings.HasPrefix(card.card.Redirect, "http://127.0.0.1:") {
		t.Errorf("redirect = %q, want loopback", card.card.Redirect)
	}
	if _, err := os.Stat(f.store.Path("vendor", f.as.mcpURL)); err != nil {
		t.Errorf("token file missing after loopback authorization: %v", err)
	}
}

func TestAuthorizeStateMismatchRefusedWithoutStoring(t *testing.T) {
	f := newFixture(t)
	card := &pasteCard{t: t, tamperState: true}
	err := f.flow(card, "vendor", "", 0).Authorize(context.Background())
	if err == nil {
		t.Fatal("Authorize() = nil, want a state mismatch failure")
	}
	if !errors.Is(err, mcpclient.ErrAuthFailed) {
		t.Errorf("error = %v, want ErrAuthFailed", err)
	}
	if _, statErr := os.Stat(f.store.Path("vendor", f.as.mcpURL)); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("token file exists after a refused flow (stat err = %v)", statErr)
	}
	for _, e := range f.audit.snapshot() {
		if e.Action == audit.AuthAuthorize {
			t.Errorf("authorize was audit-recorded for a refused flow: %+v", e)
		}
	}
}

func TestAuthorizeCancelAndTimeout(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		f := newFixture(t)
		card := &pasteCard{t: t, action: &Action{Kind: ActionCancel}}
		err := f.flow(card, "vendor", "", 0).Authorize(context.Background())
		if err == nil || !strings.Contains(err.Error(), "cancelled") {
			t.Fatalf("Authorize() = %v, want a cancelled error", err)
		}
		if !errors.Is(err, mcpclient.ErrAuthFailed) {
			t.Errorf("error = %v, want ErrAuthFailed", err)
		}
		if _, statErr := os.Stat(f.store.Path("vendor", f.as.mcpURL)); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("token file exists after cancel")
		}
	})
	t.Run("timeout", func(t *testing.T) {
		f := newFixture(t)
		card := &pasteCard{t: t, noAnswer: true}
		err := f.flow(card, "vendor", "", 25*time.Millisecond).Authorize(context.Background())
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("Authorize() = %v, want a timeout error", err)
		}
		if !errors.Is(err, mcpclient.ErrAuthFailed) {
			t.Errorf("error = %v, want ErrAuthFailed", err)
		}
		if _, statErr := os.Stat(f.store.Path("vendor", f.as.mcpURL)); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("token file exists after timeout")
		}
	})
}

func TestAuthorizeAuditFailureRefusesAndStoresNothing(t *testing.T) {
	f := newFixture(t)
	f.audit.fail = errors.New("audit trail unavailable")
	card := &pasteCard{t: t}
	err := f.flow(card, "vendor", "", 0).Authorize(context.Background())
	if err == nil {
		t.Fatal("Authorize() = nil, want refusal when the audit entry cannot be written")
	}
	if !strings.Contains(err.Error(), "audit") {
		t.Errorf("error = %v, want it to name the audit failure", err)
	}
	if _, statErr := os.Stat(f.store.Path("vendor", f.as.mcpURL)); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("token file exists after an audit failure")
	}
}

func TestRefreshUpdatesGrantAndAudits(t *testing.T) {
	f := newFixture(t)
	f.as.offline = true
	if err := f.flow(&pasteCard{t: t}, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize() = %v", err)
	}
	// Move past the stored access token's expiry.
	f.advance(2 * time.Hour)
	store := f.newStore()
	info, err := store.Info("vendor", f.as.mcpURL)
	if err != nil {
		t.Fatalf("Info() = %v", err)
	}
	if info.State != StateExpired {
		t.Fatalf("Info().State = %q, want expired", info.State)
	}
	ts := store.TokenSource("vendor", f.as.mcpURL)
	if ts == nil {
		t.Fatal("TokenSource() = nil")
	}
	tok, err := ts.Token()
	if err != nil {
		t.Fatalf("Token() = %v", err)
	}
	if tok.AccessToken != "access-token-2" {
		t.Errorf("refreshed access token = %q, want access-token-2", tok.AccessToken)
	}
	if f.as.refreshCalls != 1 {
		t.Errorf("refresh calls = %d, want 1", f.as.refreshCalls)
	}
	var stored map[string]any
	if err := json.Unmarshal(readFile(t, store.Path("vendor", f.as.mcpURL)), &stored); err != nil {
		t.Fatalf("decode token file: %v", err)
	}
	if stored["access_token"] != "access-token-2" || stored["refresh_token"] != "refresh-token-2" {
		t.Errorf("stored token = %v, want the refreshed set", stored)
	}
	if info, _ := os.Stat(store.Path("vendor", f.as.mcpURL)); info.Mode().Perm() != 0o600 {
		t.Errorf("token mode after refresh = %o, want 600", info.Mode().Perm())
	}

	var refreshes []audit.AuthEntry
	for _, e := range f.audit.snapshot() {
		if e.Action == audit.AuthRefresh {
			refreshes = append(refreshes, e)
		}
	}
	if len(refreshes) != 1 {
		t.Fatalf("refresh audit entries = %d, want 1", len(refreshes))
	}
	if refreshes[0].Server != "vendor" || refreshes[0].Issuer != f.as.issuer || refreshes[0].Expiry.IsZero() {
		t.Errorf("refresh audit = %+v, want server, issuer, expiry", refreshes[0])
	}
	encoded, _ := json.Marshal(refreshes)
	if strings.Contains(string(encoded), "access-token") || strings.Contains(string(encoded), "refresh-token") {
		t.Errorf("refresh audit carries a token value: %s", encoded)
	}
}

func TestRefreshInvalidGrantLandsOnAuthRequiredNotError(t *testing.T) {
	f := newFixture(t)
	if err := f.flow(&pasteCard{t: t}, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize() = %v", err)
	}
	f.advance(2 * time.Hour)
	f.as.mu.Lock()
	f.as.rejectsRefresh = true
	f.as.mu.Unlock()
	ts := f.newStore().TokenSource("vendor", f.as.mcpURL)
	tok, err := ts.Token()
	if err != nil {
		t.Fatalf("Token() = %v, want the stale token so the server's 401 lands on auth_required", err)
	}
	if tok.AccessToken != "access-token-1" {
		t.Errorf("token = %q, want the stale stored token", tok.AccessToken)
	}
}

func TestConcurrentRefreshLeavesOneValidToken(t *testing.T) {
	f := newFixture(t)
	if err := f.flow(&pasteCard{t: t}, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize() = %v", err)
	}
	f.advance(2 * time.Hour)
	store := NewStore(f.project, WithClock(f.clock))

	const workers = 6
	var wg sync.WaitGroup
	tokens := make([]string, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			// Each worker has its own store (two managers, not one shared).
			workerStore := NewStore(f.project, WithClock(f.clock))
			ts := workerStore.TokenSource("vendor", f.as.mcpURL)
			if ts == nil {
				errs[i] = errors.New("nil token source")
				return
			}
			tok, err := ts.Token()
			if err != nil {
				errs[i] = err
				return
			}
			tokens[i] = tok.AccessToken
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
		if tokens[i] != tokens[0] {
			t.Errorf("worker %d token = %q, worker 0 token = %q; want one shared refreshed token", i, tokens[i], tokens[0])
		}
	}
	if f.as.refreshCalls != 1 {
		t.Errorf("refresh calls = %d, want 1 (serialized by the lockfile)", f.as.refreshCalls)
	}
	var stored map[string]any
	if err := json.Unmarshal(readFile(t, store.Path("vendor", f.as.mcpURL)), &stored); err != nil {
		t.Fatalf("decode token file: %v", err)
	}
	if stored["access_token"] != tokens[0] {
		t.Errorf("stored access token = %v, want %q", stored["access_token"], tokens[0])
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(store.Path("vendor", f.as.mcpURL)), "refresh.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("refresh lockfile left behind: %v", err)
	}
}

func TestPathDerivationAndChangedURL(t *testing.T) {
	f := newFixture(t)
	if err := f.flow(&pasteCard{t: t}, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize() = %v", err)
	}
	oldURL := f.as.mcpURL
	newURL := strings.Replace(oldURL, "http://", "http://other.", 1)
	oldPath := f.store.Path("vendor", oldURL)
	newPath := f.store.Path("vendor", newURL)
	if oldPath == newPath {
		t.Fatalf("changing the server URL reused the same token path %q", oldPath)
	}
	if !strings.HasPrefix(newPath, filepath.Join(f.root, ProjectComponent(f.project))) {
		t.Errorf("new path %q is not under the project's store directory", newPath)
	}
	if _, err := os.Stat(newPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the new URL's token path exists before authorization")
	}
	if ts := f.store.TokenSource("vendor", newURL); ts != nil {
		t.Error("TokenSource() for the changed URL is non-nil; a changed URL must not reuse the old token")
	}
	info, err := f.store.Info("vendor", newURL)
	if err != nil || info.State != StateNone {
		t.Errorf("Info() for changed URL = %+v, %v; want state none", info, err)
	}
	// The token file is the only file left in the server directory (atomic
	// replace leaves no temp file).
	entries, err := os.ReadDir(filepath.Dir(oldPath))
	if err != nil {
		t.Fatalf("read server dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "token.json" {
		t.Errorf("server dir entries = %v, want only token.json", entries)
	}

	// Two projects with the same base name get different project components:
	// the absolute path is hashed.
	a := filepath.Join(t.TempDir(), "app")
	b := filepath.Join(t.TempDir(), "app")
	if ProjectComponent(a) == ProjectComponent(b) {
		t.Errorf("ProjectComponent(%q) = ProjectComponent(%q) = %q; want the path hash to differ", a, b, ProjectComponent(a))
	}
	if !strings.HasPrefix(ProjectComponent(a), "app-") {
		t.Errorf("ProjectComponent = %q, want sanitized base plus hash", ProjectComponent(a))
	}
	// The path lives under the XDG data home's styx/mcp root.
	if f.root != filepath.Join(os.Getenv("XDG_DATA_HOME"), "styx", "mcp") {
		t.Errorf("root = %q, want XDG_DATA_HOME/styx/mcp", f.root)
	}
}

func TestRevokeAuditedAndAuditFailureStillDeletes(t *testing.T) {
	f := newFixture(t)
	if err := f.flow(&pasteCard{t: t}, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize() = %v", err)
	}
	path := f.store.Path("vendor", f.as.mcpURL)
	info, err := f.store.Revoke("vendor", f.as.mcpURL)
	if err != nil {
		t.Fatalf("Revoke() = %v", err)
	}
	if info.State == StateNone || info.Issuer != f.as.issuer {
		t.Errorf("Revoke() info = %+v, want the revoked grant's metadata", info)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("token file still exists after revoke: %v", statErr)
	}
	if _, err := f.store.Revoke("vendor", f.as.mcpURL); !errors.Is(err, ErrNoAuthorization) {
		t.Errorf("second Revoke() = %v, want ErrNoAuthorization", err)
	}
	var revokes []audit.AuthEntry
	for _, e := range f.audit.snapshot() {
		if e.Action == audit.AuthRevoke {
			revokes = append(revokes, e)
		}
	}
	if len(revokes) != 1 {
		t.Fatalf("revoke audit entries = %d, want 1", len(revokes))
	}
	if revokes[0].Server != "vendor" || revokes[0].Issuer != f.as.issuer || len(revokes[0].Scopes) == 0 || revokes[0].Expiry.IsZero() {
		t.Errorf("revoke audit = %+v, want server, issuer, scopes, expiry", revokes[0])
	}
	encoded, _ := json.Marshal(revokes)
	if strings.Contains(string(encoded), "access-token") || strings.Contains(string(encoded), "refresh-token") {
		t.Errorf("revoke audit carries a token value: %s", encoded)
	}

	// Audit failure on revoke still deletes and says so loudly.
	if err := f.flow(&pasteCard{t: t}, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("second Authorize() = %v", err)
	}
	f.audit.mu.Lock()
	f.audit.fail = errors.New("disk full")
	f.audit.mu.Unlock()
	_, err = f.store.Revoke("vendor", f.as.mcpURL)
	if err == nil || !strings.Contains(err.Error(), "was deleted") || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("Revoke() with failing audit = %v, want it to say the grant was deleted but not audited", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("token file still exists after revoked-with-audit-failure: %v", statErr)
	}

	// RevokeAll deletes every stored grant, including across servers.
	f.audit.mu.Lock()
	f.audit.fail = nil
	f.audit.mu.Unlock()
	if err := f.flow(&pasteCard{t: t}, "vendor", "", 0).Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize vendor = %v", err)
	}
	other := f.flow(&pasteCard{t: t}, "other", "", 0)
	if err := other.Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize other = %v", err)
	}
	revoked, err := f.store.RevokeAll()
	if err != nil {
		t.Fatalf("RevokeAll() = %v", err)
	}
	if len(revoked) != 2 {
		t.Fatalf("RevokeAll() revoked %d entries, want 2", len(revoked))
	}
	leftover, _ := filepath.Glob(filepath.Join(f.root, "*", "*", "token.json"))
	if len(leftover) != 0 {
		t.Errorf("token files left after RevokeAll: %v", leftover)
	}
}

func TestHandlerNeverStartsAFlow(t *testing.T) {
	f := newFixture(t)
	h := f.store.Handler("vendor", f.as.mcpURL)
	ts, err := h.TokenSource(context.Background())
	if err != nil {
		t.Fatalf("TokenSource() = %v", err)
	}
	if ts != nil {
		t.Error("TokenSource() is non-nil with no stored authorization; want nil so the 401 lands on auth_required")
	}
	resp := &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("challenge"))}
	err = h.Authorize(context.Background(), httptest.NewRequest(http.MethodGet, f.as.mcpURL, nil), resp)
	if !errors.Is(err, mcpclient.ErrAuthRequired) {
		t.Errorf("Authorize() = %v, want ErrAuthRequired (no flow from a session)", err)
	}
	if f.as.dcrCalls != 0 || len(f.audit.snapshot()) != 0 {
		t.Errorf("the handler started a flow (dcr=%d, audit=%d)", f.as.dcrCalls, len(f.audit.snapshot()))
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
