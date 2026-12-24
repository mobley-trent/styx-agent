package mcpauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"golang.org/x/oauth2"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/mcpclient"
)

// ErrNoAuthorization reports a server whose stored authorization is absent.
var ErrNoAuthorization = errors.New("no stored authorization")

// AuthState is the operator-visible state of one server's stored grant (§6).
type AuthState string

const (
	// StateAuthorized is a stored grant whose access token has not expired.
	StateAuthorized AuthState = "authorized"
	// StateExpired is a stored grant whose access token has expired (its
	// refresh token may still renew it on the next use).
	StateExpired AuthState = "expired"
	// StateNone is no stored grant for the server and URL.
	StateNone AuthState = "none"
)

// Info is the operator-visible metadata of one stored authorization: what the
// grant covers, when it expires, and where its token lives. It never carries a
// token value (§6: what the operator sees in `/mcp` and `styx mcp auth`).
type Info struct {
	// Server is the configured server's name.
	Server string
	// Issuer is the authorization server that issued the grant.
	Issuer string
	// Scopes are the scopes the grant covers.
	Scopes []string
	// Expiry is when the access token expires.
	Expiry time.Time
	// Path is the token file's path, empty for StateNone.
	Path string
	// State is authorized, expired, or none.
	State AuthState
}

// AuditFunc records one authorization entry. A non-nil error refuses an
// authorization and is reported loudly for a revocation (§6, §9).
type AuditFunc func(audit.AuthEntry) error

// Store holds remote MCP authorizations per project and per server URL
// (docs/mcp-remote-and-oauth.md §6):
//
//	~/.local/share/styx/mcp/<project>/<server>-<hash>/token.json  mode 0600
//
// The project component is the sanitized project directory name plus a short
// hash of its absolute path, the way the session and engagement stores key
// theirs. The server hash is a short hash of the entry's URL, so a changed URL
// never reuses the old grant.
type Store struct {
	root       string
	projectDir string
	now        func() time.Time
	audit      AuditFunc
	client     *http.Client
}

// StoreOption configures a Store.
type StoreOption func(*Store)

// WithRoot overrides the store root (tests). An empty root means DefaultRoot.
func WithRoot(root string) StoreOption {
	return func(s *Store) {
		s.root = strings.TrimSpace(root)
	}
}

// WithClock sets the clock used for expiry checks and file metadata. Tests
// pin it.
func WithClock(now func() time.Time) StoreOption {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// WithAudit installs the audit hook authorize, refresh, and revoke report
// through. Nil records nothing.
func WithAudit(fn AuditFunc) StoreOption {
	return func(s *Store) {
		s.audit = fn
	}
}

// WithHTTPClient sets the client used for token refresh requests. Nil uses a
// bounded client.
func WithHTTPClient(c *http.Client) StoreOption {
	return func(s *Store) {
		if c != nil {
			s.client = c
		}
	}
}

// DefaultRoot is the MCP authorization store root: $XDG_DATA_HOME/styx/mcp,
// else ~/.local/share/styx/mcp. It returns "" when no home directory is known.
func DefaultRoot() string {
	if dir := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); dir != "" {
		return filepath.Join(dir, "styx", "mcp")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share", "styx", "mcp")
}

// NewStore builds the store for one project directory.
func NewStore(projectDir string, opts ...StoreOption) *Store {
	s := &Store{
		root:       DefaultRoot(),
		projectDir: projectDir,
		now:        time.Now,
		client:     &http.Client{Timeout: 30 * time.Second},
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// ProjectComponent is the per-project directory component (§6): the project
// directory's base name plus a short hash of its absolute path.
func ProjectComponent(projectDir string) string {
	abs, err := filepath.Abs(projectDir)
	if err != nil {
		abs = projectDir
	}
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	return sanitizeComponent(filepath.Base(filepath.Clean(abs))) + "-" + hex.EncodeToString(sum[:4])
}

// serverComponent is the per-server directory component: the sanitized server
// name plus a short hash of the entry's URL, so an edited URL never inherits a
// grant issued to another host (§6).
func serverComponent(server, endpoint string) string {
	sum := sha256.Sum256([]byte(endpoint))
	return sanitizeComponent(server) + "-" + hex.EncodeToString(sum[:4])
}

// sanitizeComponent reduces a value to characters safe in a file name.
func sanitizeComponent(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return "server"
	}
	return out
}

// Path is the token file for one server and URL:
// <root>/<project>/<server>-<hash>/token.json. It is "" when the store has no
// root.
func (s *Store) Path(server, endpoint string) string {
	if strings.TrimSpace(s.root) == "" {
		return ""
	}
	dir := filepath.Join(s.root, ProjectComponent(s.projectDir), serverComponent(server, endpoint))
	return filepath.Join(dir, "token.json")
}

// tokenFile is the on-disk content of token.json (§6): the token set plus what
// the grant was issued to — issuer, granted scopes, expiry, token endpoint, and
// the OAuth client credentials DCR produced. It is never exported: the store's
// public API hands out metadata (Info) and an oauth2.TokenSource, never a
// token string.
type tokenFile struct {
	Server        string           `json:"server,omitempty"`
	AccessToken   string           `json:"access_token"`
	RefreshToken  string           `json:"refresh_token,omitempty"`
	TokenType     string           `json:"token_type,omitempty"`
	Expiry        time.Time        `json:"expiry,omitempty"`
	Issuer        string           `json:"issuer,omitempty"`
	Scopes        []string         `json:"scopes,omitempty"`
	TokenEndpoint string           `json:"token_endpoint,omitempty"`
	TokenAuth     oauth2.AuthStyle `json:"token_auth_style,omitempty"`
	ClientID      string           `json:"client_id,omitempty"`
	ClientSecret  string           `json:"client_secret,omitempty"`
}

// readTokenFile loads one token file. A missing file returns (nil, nil).
func readTokenFile(path string) (*tokenFile, error) {
	if path == "" {
		return nil, nil
	}
	//nolint:gosec // the path is derived from the store root and sanitized names.
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("mcpauth: read %s: %w", path, err)
	}
	var f tokenFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("mcpauth: %s: %w", path, err)
	}
	return &f, nil
}

// Info reports one server's stored authorization metadata. A missing token
// file is StateNone, never an error.
func (s *Store) Info(server, endpoint string) (Info, error) {
	path := s.Path(server, endpoint)
	f, err := readTokenFile(path)
	if err != nil {
		return Info{}, err
	}
	if f == nil {
		return Info{Server: server, Path: path, State: StateNone}, nil
	}
	return s.infoFrom(server, path, f), nil
}

// infoFrom renders a token file's metadata for the operator.
func (s *Store) infoFrom(server, path string, f *tokenFile) Info {
	state := StateAuthorized
	if !f.Expiry.IsZero() && !s.now().Before(f.Expiry) {
		state = StateExpired
	}
	name := f.Server
	if name == "" {
		name = server
	}
	return Info{
		Server: name,
		Issuer: f.Issuer,
		Scopes: append([]string(nil), f.Scopes...),
		Expiry: f.Expiry,
		Path:   path,
		State:  state,
	}
}

// TokenSource returns the token source backed by the stored authorization, or
// nil when none is stored. The source refreshes an expired token through the
// stored token endpoint, serialized by a short-lived lockfile so two sessions
// cannot both spend a single-use refresh token, and persists each refresh.
func (s *Store) TokenSource(server, endpoint string) oauth2.TokenSource {
	path := s.Path(server, endpoint)
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	return &storeSource{store: s, server: server, path: path}
}

// storeClient returns the OAuth client credentials already stored for this
// server, so a later flow reuses the DCR registration instead of registering a
// duplicate (§6). Empty values mean none is stored.
func (s *Store) storeClient(server, endpoint string) (clientID, clientSecret, issuer string) {
	f, err := readTokenFile(s.Path(server, endpoint))
	if err != nil || f == nil {
		return "", "", ""
	}
	return f.ClientID, f.ClientSecret, f.Issuer
}

// save writes one token file atomically: a temp file in the same directory
// with mode 0600, then a rename, so a crash leaves the previous token or none
// — never a half-written one (§6).
func (s *Store) save(path string, f tokenFile) error {
	if path == "" {
		return errors.New("mcpauth: no store root (no home directory)")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mcpauth: create %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("mcpauth: encode token file: %w", err)
	}
	data = append(data, '\n')
	tmp := filepath.Join(dir, ".token-"+randomHex(6)+".tmp")
	//nolint:gosec // the path is derived from the store root and sanitized names.
	fh, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("mcpauth: create %s: %w", tmp, err)
	}
	if _, err := fh.Write(data); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("mcpauth: write %s: %w", tmp, err)
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("mcpauth: sync %s: %w", tmp, err)
	}
	if err := fh.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("mcpauth: close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("mcpauth: replace %s: %w", path, err)
	}
	return nil
}

// randomHex returns n random bytes as hex.
func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// storeSource is the oauth2.TokenSource over one stored authorization. It
// reads the token file on each call and refreshes under a lockfile.
type storeSource struct {
	store  *Store
	server string
	path   string
}

// Token returns a usable token, refreshing and persisting an expired one under
// the server's lockfile. A refresh token the issuer refused returns the stale
// token, so the transport presents it and the server's 401 lands on
// auth_required (§9); any other refresh failure is a named error carrying no
// token or response body.
func (s *storeSource) Token() (*oauth2.Token, error) {
	f, err := readTokenFile(s.path)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, fmt.Errorf("%w: mcp server %q", ErrNoAuthorization, s.server)
	}
	if s.store.valid(f) {
		return tokenOf(f), nil
	}
	release, err := s.store.acquireLock(s.path)
	if err != nil {
		return nil, err
	}
	defer release()

	// Another session may have refreshed while this one waited for the lock:
	// re-read and use that token instead of spending the refresh token twice.
	f, err = readTokenFile(s.path)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, fmt.Errorf("%w: mcp server %q", ErrNoAuthorization, s.server)
	}
	if s.store.valid(f) {
		return tokenOf(f), nil
	}
	refreshed, stale, err := s.refresh(f)
	if err != nil {
		return nil, err
	}
	if stale != nil {
		return stale, nil
	}
	if err := s.store.save(s.path, *refreshed); err != nil {
		return nil, err
	}
	entry := audit.AuthEntry{
		Action: audit.AuthRefresh,
		Server: s.server,
		Issuer: refreshed.Issuer,
		Scopes: refreshed.Scopes,
		Expiry: refreshed.Expiry,
	}
	if s.store.audit != nil {
		if err := s.store.audit(entry); err != nil {
			// The rotated token is already saved so a single-use refresh token
			// is not lost; the call that needed it still fails, and the trail
			// says the refresh was not recorded.
			return nil, fmt.Errorf("mcp server %q: token refreshed but the audit entry could not be written: %w", s.server, err)
		}
	}
	return tokenOf(refreshed), nil
}

// valid reports whether the stored access token is still usable.
func (s *Store) valid(f *tokenFile) bool {
	if f.Expiry.IsZero() {
		return true
	}
	// The same ten-second early-refresh margin oauth2 uses.
	return s.now().Add(10 * time.Second).Before(f.Expiry)
}

// tokenOf renders a token file as the oauth2 token the transport uses.
func tokenOf(f *tokenFile) *oauth2.Token {
	return &oauth2.Token{
		AccessToken:  f.AccessToken,
		RefreshToken: f.RefreshToken,
		TokenType:    f.TokenType,
		Expiry:       f.Expiry,
	}
}

// refresh spends the stored refresh token. It returns (refreshed, nil, nil) on
// success; (nil, stale, nil) when the issuer refused the refresh grant, so the
// caller presents the stale token and the resulting 401 produces auth_required
// (§9); or an error naming the failure without any token or response body.
func (s *storeSource) refresh(f *tokenFile) (*tokenFile, *oauth2.Token, error) {
	if f.RefreshToken == "" {
		// No refresh token: present the expired access token so the server's
		// 401 surfaces auth_required rather than a mysterious failure (§9).
		return nil, tokenOf(f), nil
	}
	if f.TokenEndpoint == "" {
		return nil, nil, fmt.Errorf("mcp server %q: the stored authorization has no token endpoint to refresh at", s.server)
	}
	cfg := oauth2.Config{
		ClientID:     f.ClientID,
		ClientSecret: f.ClientSecret,
		Endpoint: oauth2.Endpoint{
			TokenURL:  f.TokenEndpoint,
			AuthStyle: f.TokenAuth,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, oauth2.HTTPClient, s.store.client)
	stale := tokenOf(f)
	// Force the refresh: the store's clock, not oauth2's wall clock, decided
	// the token is expired, so the seed token is marked expired to make
	// oauth2 spend the refresh token instead of returning the stale access
	// token.
	seed := &oauth2.Token{AccessToken: f.AccessToken, RefreshToken: f.RefreshToken, TokenType: f.TokenType, Expiry: time.Unix(0, 0)}
	tok, err := cfg.TokenSource(ctx, seed).Token()
	if err != nil {
		var retrieve *oauth2.RetrieveError
		if errors.As(err, &retrieve) && retrieve.ErrorCode == "invalid_grant" {
			return nil, stale, nil
		}
		return nil, nil, fmt.Errorf("mcp server %q: token refresh failed: %v", s.server, refreshReason(err))
	}
	next := *f
	next.AccessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		next.RefreshToken = tok.RefreshToken
	}
	if tok.TokenType != "" {
		next.TokenType = tok.TokenType
	}
	next.Expiry = tok.Expiry
	return &next, nil, nil
}

// refreshReason renders a refresh failure without echoing a response body that
// could carry a credential (§6).
func refreshReason(err error) string {
	var retrieve *oauth2.RetrieveError
	if errors.As(err, &retrieve) {
		if retrieve.ErrorCode != "" {
			msg := "oauth2: " + retrieve.ErrorCode
			if retrieve.ErrorDescription != "" {
				msg += ": " + retrieve.ErrorDescription
			}
			return msg
		}
		if retrieve.Response != nil {
			return fmt.Sprintf("the token endpoint answered HTTP %d", retrieve.Response.StatusCode)
		}
		return "the token endpoint refused the request"
	}
	return err.Error()
}

// acquireLock takes the server's short-lived refresh lockfile (§6), returning
// the release function. A holder that crashed leaves a stale lock; one older
// than 30 seconds is reclaimed.
func (s *Store) acquireLock(tokenPath string) (func(), error) {
	lock := filepath.Join(filepath.Dir(tokenPath), "refresh.lock")
	deadline := time.Now().Add(15 * time.Second)
	for {
		//nolint:gosec // the path is derived from the store root and sanitized names.
		fh, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(fh, "%d\n", os.Getpid())
			_ = fh.Close()
			return func() { _ = os.Remove(lock) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("mcpauth: lock %s: %w", lock, err)
		}
		if info, statErr := os.Stat(lock); statErr == nil && time.Since(info.ModTime()) > 30*time.Second {
			_ = os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("mcpauth: timed out waiting for the refresh lock %s", lock)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Revoke deletes one server's stored authorization. The deletion is audited
// before the file is removed: an audit failure is reported, but the file is
// still deleted — deletion is the safe direction — and the error says so (§9).
func (s *Store) Revoke(server, endpoint string) (Info, error) {
	path := s.Path(server, endpoint)
	f, err := readTokenFile(path)
	if err != nil {
		return Info{}, err
	}
	if f == nil {
		return Info{Server: server, Path: path, State: StateNone}, fmt.Errorf("%w for server %q", ErrNoAuthorization, server)
	}
	info := s.infoFrom(server, path, f)
	var auditErr error
	if s.audit != nil {
		auditErr = s.audit(audit.AuthEntry{
			Action: audit.AuthRevoke,
			Server: server,
			Issuer: info.Issuer,
			Scopes: info.Scopes,
			Expiry: info.Expiry,
		})
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return info, fmt.Errorf("mcpauth: delete %s: %w", path, err)
	}
	_ = os.Remove(filepath.Dir(path))
	if auditErr != nil {
		return info, fmt.Errorf("the stored authorization for %q was deleted, but its audit entry could not be written: %w", server, auditErr)
	}
	return info, nil
}

// RevokeAll deletes every stored MCP authorization under the store root (for
// every project, per docs/mcp-remote-and-oauth.md §9: `--revoke --all` deletes
// every stored authorization for the user). Each deletion is audited; a failed
// audit entry still deletes and is reported.
func (s *Store) RevokeAll() ([]Info, error) {
	if strings.TrimSpace(s.root) == "" {
		return nil, errors.New("mcpauth: no store root (no home directory)")
	}
	var paths []string
	err := filepath.WalkDir(s.root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if !d.IsDir() && d.Name() == "token.json" {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("mcpauth: list stored authorizations: %w", err)
	}
	var revoked []Info
	var errs []error
	for _, path := range paths {
		f, err := readTokenFile(path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if f == nil {
			continue
		}
		server := f.Server
		if server == "" {
			server = filepath.Base(filepath.Dir(path))
		}
		info := s.infoFrom(server, path, f)
		if s.audit != nil {
			if err := s.audit(audit.AuthEntry{
				Action: audit.AuthRevoke,
				Server: info.Server,
				Issuer: info.Issuer,
				Scopes: info.Scopes,
				Expiry: info.Expiry,
			}); err != nil {
				errs = append(errs, fmt.Errorf("the stored authorization for %q was deleted, but its audit entry could not be written: %w", info.Server, err))
			}
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("mcpauth: delete %s: %w", path, err))
			continue
		}
		_ = os.Remove(filepath.Dir(path))
		revoked = append(revoked, info)
	}
	return revoked, errors.Join(errs...)
}

// Handler returns the auth.OAuthHandler a remote connection uses for this
// server: it supplies the stored token source and never starts a flow from a
// session or a tool call (ADR-0020). A 401 or 403 therefore lands on
// auth_required, with the operator's own command as the fix (§5, §9).
func (s *Store) Handler(server, endpoint string) auth.OAuthHandler {
	return storeHandler{store: s, server: server, endpoint: endpoint}
}

// storeHandler adapts the store to the SDK's OAuth handler seam.
type storeHandler struct {
	store    *Store
	server   string
	endpoint string
}

// TokenSource returns the stored authorization's token source, or nil when no
// authorization is stored so the request goes out unauthenticated and its 401
// produces auth_required.
func (h storeHandler) TokenSource(context.Context) (oauth2.TokenSource, error) {
	return h.store.TokenSource(h.server, h.endpoint), nil
}

// Authorize refuses to open a browser or start a flow on the session's behalf:
// authorization is an operator act (ADR-0020). The response body is drained
// and closed as the SDK contract expects.
func (h storeHandler) Authorize(_ context.Context, _ *http.Request, resp *http.Response) error {
	if resp != nil && resp.Body != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	return fmt.Errorf("%w: %s rejected the request", mcpclient.ErrAuthRequired, hostOf(h.endpoint))
}

// hostOf names a URL's host for an error message: a host, never a path or a
// query that could carry a credential.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "the endpoint"
	}
	return u.Host
}
