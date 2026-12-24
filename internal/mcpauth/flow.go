package mcpauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/mcpclient"
)

// DefaultWindow is the five-minute authorization window (§7).
const DefaultWindow = 5 * time.Minute

// Card is the authorization card the operator sees while a flow waits for its
// redirect (§7). It is not a permission prompt: no policy verdict produced it,
// and answering it authorizes a server rather than a tool call.
type Card struct {
	// Server is the configured server's name.
	Server string
	// Endpoint is the MCP endpoint's URL.
	Endpoint string
	// Issuer is the authorization server's issuer identifier.
	Issuer string
	// Scopes are the scopes the request asks for.
	Scopes []string
	// URL is the authorization URL to open in a browser.
	URL string
	// Redirect is the loopback callback address the listener holds.
	Redirect string
	// Deadline is when the five-minute window closes.
	Deadline time.Time
}

// ActionKind is one operator input on the authorization card.
type ActionKind string

const (
	// ActionPaste carries a redirect URL the operator pasted from a host with
	// no browser to open.
	ActionPaste ActionKind = "paste"
	// ActionCancel reports the operator dismissed the card.
	ActionCancel ActionKind = "cancel"
)

// Action is one operator input on the authorization card.
type Action struct {
	Kind ActionKind
	// URL is the pasted redirect URL for ActionPaste.
	URL string
}

// CardUI is the operator-facing card surface: the TUI renders it as a live
// card and the CLI prints it. Show presents the card and returns the channel
// of operator inputs plus a close function that removes the card when the flow
// ends. The card itself handles opening a browser; only a pasted redirect and
// a cancellation come back here.
type CardUI interface {
	Show(card Card) (actions <-chan Action, closeCard func(), err error)
}

// Flow drives one operator-initiated authorization for one remote server
// (docs/mcp-remote-and-oauth.md §7): authorization-code with PKCE through the
// SDK's auth.AuthorizationCodeHandler, DCR by default or client_id
// preregistration when the entry sets one, scopes as discovered, and
// offline_access requested when the authorization server advertises it.
type Flow struct {
	// Store is the token store the grant is persisted to.
	Store *Store
	// Server is the configured server's name.
	Server string
	// URL is the server's MCP endpoint.
	URL string
	// ClientID is the entry's preregistered client id; empty means dynamic
	// client registration.
	ClientID string
	// HTTPClient is used for discovery, registration, and token exchange.
	// Nil uses a bounded client.
	HTTPClient *http.Client
	// Card is the operator surface. Nil refuses the flow: there is no surface
	// to authorize through.
	Card CardUI
	// Window is the authorization window; zero means DefaultWindow.
	Window time.Duration
}

// Authorize runs the flow and stores the grant. Every failure is an
// auth_failed reason: the flow was cancelled, timed out, or refused, or the
// credential could not be assembled (§9). Nothing is stored when the audit
// entry cannot be written (§6).
func (f *Flow) Authorize(ctx context.Context) error {
	err := f.run(ctx)
	if err == nil {
		return nil
	}
	if errors.Is(err, mcpclient.ErrAuthFailed) {
		return err
	}
	return fmt.Errorf("%w: %s: %w", mcpclient.ErrAuthFailed, f.Server, safeFlowError(err))
}

func (f *Flow) window() time.Duration {
	if f.Window > 0 {
		return f.Window
	}
	return DefaultWindow
}

func (f *Flow) httpClient() *http.Client {
	if f.HTTPClient != nil {
		return f.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// flowError is one loopback callback result.
type flowResult struct {
	result *auth.AuthorizationResult
	err    error
}

// run is the flow itself.
func (f *Flow) run(ctx context.Context) error {
	if f.Store == nil {
		return errors.New("mcpauth: a store is required")
	}
	if strings.TrimSpace(f.Server) == "" {
		return errors.New("mcpauth: a server name is required")
	}
	if strings.TrimSpace(f.URL) == "" {
		return errors.New("mcpauth: a server URL is required")
	}
	if f.Card == nil {
		return errors.New("an authorization needs an interactive terminal; run styx mcp auth " + f.Server)
	}
	client := f.httpClient()

	// The loopback listener on 127.0.0.1:<ephemeral> receives the redirect
	// (§7). Its URL is created before the SDK handler, because DCR registers
	// the redirect URI.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("could not open the loopback callback listener: %w", err)
	}
	defer func() { _ = listener.Close() }()
	redirectURL := "http://" + listener.Addr().String() + "/callback"

	callbacks := make(chan flowResult, 1)
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() {
			res, err := parseRedirectQuery(r.URL.Query())
			callbacks <- flowResult{result: res, err: err}
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<!doctype html><title>styx authorization</title><p>Authorization received. You can close this window.")
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()

	// Probe the endpoint unauthenticated so the handler sees the server's real
	// WWW-Authenticate challenge, and best-effort discovery gives the card its
	// issuer and scopes before the handler performs its own discovery.
	challenge, status, err := f.probe(ctx, client)
	if err != nil {
		return fmt.Errorf("could not reach %s: %w", hostOf(f.URL), err)
	}
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return fmt.Errorf("%s did not ask for authorization (HTTP %d)", hostOf(f.URL), status)
	}
	preIssuer, preScopes := discover(ctx, f.URL, challenge, client)

	var callbackIss string
	var requestedScopes []string
	issuerForSave := func() string {
		if callbackIss != "" {
			return callbackIss
		}
		if preIssuer != "" {
			return preIssuer
		}
		return originOf(f.URL)
	}
	scopesForSave := func() []string {
		if len(requestedScopes) > 0 {
			return append([]string(nil), requestedScopes...)
		}
		return append([]string(nil), preScopes...)
	}

	fetcher := func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
		scopes := preScopes
		if u, err := url.Parse(args.URL); err == nil {
			if requested := strings.Fields(u.Query().Get("scope")); len(requested) > 0 {
				scopes = requested
			}
		}
		requestedScopes = append([]string(nil), scopes...)
		deadline := time.Now().Add(f.window())
		card := Card{
			Server:   f.Server,
			Endpoint: f.URL,
			Issuer:   preIssuer,
			Scopes:   scopes,
			URL:      args.URL,
			Redirect: redirectURL,
			Deadline: deadline,
		}
		actions, closeCard, err := f.Card.Show(card)
		if err != nil {
			return nil, err
		}
		defer closeCard()

		waitCtx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		for {
			select {
			case res := <-callbacks:
				if res.err != nil {
					return nil, res.err
				}
				callbackIss = res.result.Iss
				return res.result, nil
			case act, ok := <-actions:
				if !ok {
					return nil, errors.New("the authorization card closed")
				}
				switch act.Kind {
				case ActionCancel:
					return nil, errors.New("authorization cancelled")
				case ActionPaste:
					res, err := parsePastedRedirect(act.URL)
					if err != nil {
						return nil, err
					}
					callbackIss = res.Iss
					return res, nil
				}
			case <-waitCtx.Done():
				if ctx.Err() != nil {
					return nil, fmt.Errorf("authorization cancelled: %w", ctx.Err())
				}
				return nil, fmt.Errorf("authorization timed out after %s", f.window())
			}
		}
	}

	newTokenSource := func(_ context.Context, cfg *oauth2.Config, tok *oauth2.Token) (oauth2.TokenSource, error) {
		issuer := issuerForSave()
		scopes := scopesForSave()
		if granted := tokenScopes(tok); len(granted) > 0 {
			scopes = granted
		}
		// Audit first: an authorization whose entry cannot be written is
		// refused and no token is stored (§6, §9).
		if f.Store.audit != nil {
			entry := audit.AuthEntry{
				Action: audit.AuthAuthorize,
				Server: f.Server,
				Issuer: issuer,
				Scopes: scopes,
				Expiry: tok.Expiry,
			}
			if err := f.Store.audit(entry); err != nil {
				return nil, fmt.Errorf("authorization refused: the audit entry could not be written: %w", err)
			}
		}
		file := tokenFile{
			Server:        f.Server,
			AccessToken:   tok.AccessToken,
			RefreshToken:  tok.RefreshToken,
			TokenType:     tok.TokenType,
			Expiry:        tok.Expiry,
			Issuer:        issuer,
			Scopes:        scopes,
			TokenEndpoint: cfg.Endpoint.TokenURL,
			TokenAuth:     cfg.Endpoint.AuthStyle,
			ClientID:      cfg.ClientID,
			ClientSecret:  cfg.ClientSecret,
		}
		if err := f.Store.save(f.Store.Path(f.Server, f.URL), file); err != nil {
			return nil, err
		}
		ts := f.Store.TokenSource(f.Server, f.URL)
		if ts == nil {
			return nil, errors.New("the stored authorization could not be read back")
		}
		return ts, nil
	}

	handlerCfg := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL:              redirectURL,
		Client:                   client,
		RequestRefreshToken:      true,
		AuthorizationCodeFetcher: fetcher,
		NewTokenSource:           newTokenSource,
	}
	storedID, storedSecret, storedIssuer := f.Store.storeClient(f.Server, f.URL)
	switch {
	case f.ClientID != "":
		// The entry names a preregistered client: no DCR (§7).
		handlerCfg.PreregisteredClient = &oauthex.ClientCredentials{ClientID: f.ClientID}
	case storedID != "":
		// A client registered by an earlier flow is reused, so a server that
		// refuses duplicate registrations keeps working across restarts (§6).
		creds := &oauthex.ClientCredentials{ClientID: storedID, Issuer: storedIssuer}
		if storedSecret != "" {
			creds.ClientSecretAuth = &oauthex.ClientSecretAuth{ClientSecret: storedSecret}
		}
		handlerCfg.PreregisteredClient = creds
	default:
		handlerCfg.DynamicClientRegistrationConfig = &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				RedirectURIs:            []string{redirectURL},
				TokenEndpointAuthMethod: "none",
				GrantTypes:              []string{"authorization_code", "refresh_token"},
				ResponseTypes:           []string{"code"},
				ClientName:              "styx",
			},
		}
	}

	handler, err := auth.NewAuthorizationCodeHandler(handlerCfg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.URL, nil)
	if err != nil {
		return fmt.Errorf("invalid server URL: %w", err)
	}
	// The handler drives discovery, registration, the authorization code
	// exchange, and token persistence through the fetcher and NewTokenSource.
	resp := &http.Response{
		StatusCode: status,
		Header:     challenge,
		Body:       io.NopCloser(strings.NewReader("")),
	}
	if err := handler.Authorize(ctx, req, resp); err != nil {
		return safeFlowError(err)
	}
	return nil
}

// probe sends an unauthenticated MCP initialize request and returns the
// response's WWW-Authenticate headers and status. The body is drained and
// closed so the connection can be reused.
func (f *Flow) probe(ctx context.Context, client *http.Client) (http.Header, int, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, f.URL, strings.NewReader(`{"jsonrpc":"2.0","id":0,"method":"initialize"}`))
	if err != nil {
		return nil, 0, fmt.Errorf("invalid server URL: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.Header.Clone(), resp.StatusCode, nil
}

// parseRedirectQuery reads the authorization response from a redirect URL's
// query. The SDK validates `state` and PKCE; this only extracts what it needs.
func parseRedirectQuery(q url.Values) (*auth.AuthorizationResult, error) {
	if e := q.Get("error"); e != "" {
		if desc := q.Get("error_description"); desc != "" {
			return nil, fmt.Errorf("the authorization server refused the request: %s (%s)", e, desc)
		}
		return nil, fmt.Errorf("the authorization server refused the request: %s", e)
	}
	code := q.Get("code")
	if code == "" {
		return nil, errors.New("the redirect carries no authorization code")
	}
	return &auth.AuthorizationResult{
		Code:  code,
		State: q.Get("state"),
		Iss:   q.Get("iss"),
	}, nil
}

// parsePastedRedirect parses the redirect URL an operator pasted from a host
// with no browser (§7). It is the same redirect the loopback listener would
// have received; state and PKCE still apply.
func parsePastedRedirect(raw string) (*auth.AuthorizationResult, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("no redirect URL was pasted")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("the pasted value is not a redirect URL")
	}
	return parseRedirectQuery(u.Query())
}

// discover finds the issuer and advertised scopes before the card is shown.
// Discovery is best-effort: the SDK handler performs its own discovery and
// reports real failures, so a failure here leaves the issuer as the endpoint's
// origin and the scopes as whatever the challenge advertised.
func discover(ctx context.Context, endpoint string, challenge http.Header, client *http.Client) (string, []string) {
	discoverCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	challenges, _ := oauthex.ParseWWWAuthenticate(challenge.Values("WWW-Authenticate"))
	var metadataURL string
	var challengeScopes []string
	for _, c := range challenges {
		if !strings.EqualFold(c.Scheme, "bearer") {
			continue
		}
		if metadataURL == "" {
			metadataURL = c.Params["resource_metadata"]
		}
		if challengeScopes == nil && c.Params["scope"] != "" {
			challengeScopes = strings.Fields(c.Params["scope"])
		}
	}
	prm := resolveResourceMetadata(discoverCtx, metadataURL, endpoint, client)
	if prm == nil {
		return originOf(endpoint), challengeScopes
	}
	issuer := originOf(endpoint)
	if len(prm.AuthorizationServers) > 0 {
		issuer = prm.AuthorizationServers[0]
	}
	scopes := append([]string(nil), prm.ScopesSupported...)
	if meta, err := auth.GetAuthServerMetadata(discoverCtx, issuer, client); err == nil && meta != nil {
		if meta.Issuer != "" {
			issuer = meta.Issuer
		}
		if len(meta.ScopesSupported) > 0 {
			scopes = append([]string(nil), meta.ScopesSupported...)
		}
	}
	if len(scopes) == 0 && len(challengeScopes) > 0 {
		scopes = challengeScopes
	}
	return issuer, scopes
}

// resolveResourceMetadata tries the challenge's resource_metadata URL, then
// the well-known locations at the MCP endpoint's path and root.
func resolveResourceMetadata(ctx context.Context, metadataURL, endpoint string, client *http.Client) *oauthex.ProtectedResourceMetadata {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil
	}
	type candidate struct{ url, resource string }
	var candidates []candidate
	if metadataURL != "" {
		candidates = append(candidates, candidate{metadataURL, endpoint})
	}
	mu := *u
	mu.Path = "/.well-known/oauth-protected-resource/" + strings.TrimLeft(u.Path, "/")
	candidates = append(candidates, candidate{mu.String(), endpoint})
	root := *u
	root.Path = "/.well-known/oauth-protected-resource"
	rootRes := *u
	rootRes.Path = ""
	candidates = append(candidates, candidate{root.String(), rootRes.String()})
	for _, c := range candidates {
		prm, err := oauthex.GetProtectedResourceMetadata(ctx, c.url, c.resource, client)
		if err == nil && prm != nil {
			return prm
		}
	}
	return nil
}

// originOf is a URL's scheme://host, used when no issuer metadata is reachable.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// tokenScopes reads the granted scopes from a token response's scope field.
func tokenScopes(tok *oauth2.Token) []string {
	if tok == nil {
		return nil
	}
	if raw, ok := tok.Extra("scope").(string); ok {
		return strings.Fields(raw)
	}
	return nil
}

// retrieveReason renders an oauth2.RetrieveError without echoing a response
// body that could carry a credential (§6). It reports false for other errors.
func retrieveReason(err error) (string, bool) {
	var retrieve *oauth2.RetrieveError
	if !errors.As(err, &retrieve) {
		return "", false
	}
	if retrieve.ErrorCode != "" {
		msg := "oauth2: " + retrieve.ErrorCode
		if retrieve.ErrorDescription != "" {
			msg += ": " + retrieve.ErrorDescription
		}
		return msg, true
	}
	if retrieve.Response != nil {
		return fmt.Sprintf("the token endpoint answered HTTP %d", retrieve.Response.StatusCode), true
	}
	return "the token endpoint refused the request", true
}

// safeFlowError renders a flow error without echoing a token or a token
// response body (§6).
func safeFlowError(err error) error {
	if reason, ok := retrieveReason(err); ok {
		return errors.New(reason)
	}
	return err
}
