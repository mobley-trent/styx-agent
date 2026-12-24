package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/term"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/config"
	"github.com/mobley-trent/styx-agent/internal/mcpauth"
)

// MCPOptions configures `styx mcp` (docs/mcp-remote-and-oauth.md §13):
//
//	styx mcp auth <server>      authorize a remote OAuth server
//	styx mcp auth --revoke <server>
//	styx mcp auth --revoke --all
//	styx mcp auth               list every configured server (read-only)
type MCPOptions struct {
	// ProjectDir is the project root. Empty uses the working directory.
	ProjectDir string
	// Server names the server to authorize or revoke.
	Server string
	// Revoke selects revocation instead of authorization.
	Revoke bool
	// All revokes every stored authorization for the user (needs Revoke).
	All bool
	// Stdin is the operator's input for the authorization card and pasted
	// redirect URL. Nil uses os.Stdin.
	Stdin io.Reader
	// Stdout receives the authorization card. Nil uses os.Stdout.
	Stdout io.Writer
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
	// OpenBrowser opens the authorization URL when the operator types o. Nil
	// uses the platform opener.
	OpenBrowser func(string) error
}

// MCP runs one `styx mcp auth` command and returns its stdout text. A usage
// mistake (bad flag combination, unknown server, wrong auth kind) returns a
// UsageError; an operational failure returns a plain error.
func MCP(ctx context.Context, opts MCPOptions) (string, error) {
	projectDir := strings.TrimSpace(opts.ProjectDir)
	if projectDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("determine working directory: %w", err)
		}
		projectDir = wd
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	open := opts.OpenBrowser
	if open == nil {
		open = openURL
	}

	cfg, err := config.Load(config.DefaultGlobalPath(), config.ProjectPath(projectDir))
	if err != nil {
		return "", UsageError{Message: err.Error()}
	}

	find := func(name string) (config.MCPServer, bool) {
		for _, s := range cfg.MCP.Servers {
			if s.Name == name {
				return s, true
			}
		}
		return config.MCPServer{}, false
	}

	if opts.All && (!opts.Revoke || opts.Server != "") {
		return "", UsageError{Message: "usage: styx mcp auth [<server> | --revoke <server> | --revoke --all]"}
	}
	if opts.Revoke && opts.Server == "" && !opts.All {
		return "", UsageError{Message: "usage: styx mcp auth --revoke <server> or --revoke --all"}
	}

	// The read-only listing needs no audit writer and no network: it reports
	// every configured server and its stored grant state (§13).
	if !opts.Revoke && opts.Server == "" {
		store := mcpauth.NewStore(projectDir, mcpauth.WithClock(now))
		return mcpListing(cfg, store), nil
	}

	// Revocation asks for confirmation before touching the trail or deleting a
	// grant (§9). The probe store reads grant metadata without an audit hook.
	var revokeSrv config.MCPServer
	if opts.Revoke {
		if opts.All {
			yes, err := confirmRevokeCLI(stdin, stdout, "revoke every stored MCP authorization for this user? (local only: tokens stay valid at their issuers until they expire or are revoked there)")
			if err != nil {
				return "", err
			}
			if !yes {
				return "", errors.New("revocation cancelled; nothing was deleted")
			}
		} else {
			srv, ok := find(opts.Server)
			if !ok {
				return "", UsageError{Message: fmt.Sprintf("no MCP server named %q in the config", opts.Server)}
			}
			if !srv.IsHTTP() || srv.Auth != config.AuthOAuth {
				return "", UsageError{Message: fmt.Sprintf("server %q has no stored OAuth authorization (auth: %s)", srv.Name, srv.Auth)}
			}
			probe := mcpauth.NewStore(projectDir, mcpauth.WithClock(now))
			info, err := probe.Info(srv.Name, srv.URL)
			if err != nil {
				return "", err
			}
			if info.State == mcpauth.StateNone {
				return "", fmt.Errorf("no stored authorization for MCP server %q", srv.Name)
			}
			yes, err := confirmRevokeCLI(stdin, stdout, fmt.Sprintf("revoke the stored authorization for %s? (local only: the token stays valid at the issuer until it expires or is revoked there)", srv.Name))
			if err != nil {
				return "", err
			}
			if !yes {
				return "", errors.New("revocation cancelled; nothing was deleted")
			}
			revokeSrv = srv
		}
	}

	// Authorize and revoke both write auth audit entries; when the trail
	// cannot be opened the action is refused (§9).
	writer, err := audit.OpenSession(projectDir, audit.WithClock(now))
	if err != nil {
		return "", fmt.Errorf("open the audit trail: %w", err)
	}
	defer func() { _ = writer.Close() }()
	auditFn := func(entry audit.AuthEntry) error { return writer.AppendAuth(entry, audit.ModeSafe) }
	store := mcpauth.NewStore(projectDir, mcpauth.WithClock(now), mcpauth.WithAudit(auditFn))

	if opts.Revoke {
		if opts.All {
			revoked, err := store.RevokeAll()
			if err != nil {
				return fmt.Sprintf("revoked %d stored MCP authorization(s)\n", len(revoked)), err
			}
			if len(revoked) == 0 {
				return "no stored MCP authorizations to revoke\n", nil
			}
			return fmt.Sprintf("revoked %d stored MCP authorization(s) (local only: tokens stay valid at their issuers until they expire or are revoked there)\n", len(revoked)), nil
		}
		info, err := store.Revoke(revokeSrv.Name, revokeSrv.URL)
		if err != nil {
			msg := fmt.Sprintf("revoked the stored authorization for %s", revokeSrv.Name)
			if info.State != mcpauth.StateNone && info.Path != "" {
				msg += " (deleted " + info.Path + ")"
			}
			return msg + "\n", err
		}
		return fmt.Sprintf("revoked the stored authorization for %s (local only: the token stays valid at the issuer until it expires or is revoked there)\n", revokeSrv.Name), nil
	}

	srv, ok := find(opts.Server)
	if !ok {
		return "", UsageError{Message: fmt.Sprintf("no MCP server named %q in the config", opts.Server)}
	}
	if !srv.IsHTTP() {
		return "", UsageError{Message: fmt.Sprintf("server %q is not an HTTP server; only a remote OAuth server needs authorization", srv.Name)}
	}
	if srv.Auth != config.AuthOAuth {
		return "", UsageError{Message: fmt.Sprintf("server %q uses auth: %s, not oauth; it has no authorization flow", srv.Name, srv.Auth)}
	}
	if f, ok := stdin.(*os.File); ok && !term.IsTerminal(f.Fd()) {
		return "", errors.New("styx mcp auth needs an interactive terminal")
	}

	flow := mcpauth.Flow{
		Store:    store,
		Server:   srv.Name,
		URL:      srv.URL,
		ClientID: srv.ClientID,
		Card:     cliAuthCard{in: stdin, out: stdout, open: open},
	}
	if err := flow.Authorize(ctx); err != nil {
		return "", err
	}
	info, err := store.Info(srv.Name, srv.URL)
	if err != nil {
		return fmt.Sprintf("authorized %s\n", srv.Name), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "authorized %s", srv.Name)
	if info.Issuer != "" {
		b.WriteString(": issuer " + info.Issuer)
	}
	if len(info.Scopes) > 0 {
		b.WriteString(", scopes " + strings.Join(info.Scopes, " "))
	}
	if !info.Expiry.IsZero() {
		b.WriteString(", expires " + info.Expiry.UTC().Format(time.RFC3339))
	}
	if info.Path != "" {
		b.WriteString("; stored at " + info.Path)
	}
	b.WriteString("\n")
	return b.String(), nil
}

// mcpListing renders the read-only `styx mcp auth` listing: every configured
// server with transport, auth state, issuer, scopes, expiry, and token path.
// Nothing here is a token value.
func mcpListing(cfg *config.Config, store *mcpauth.Store) string {
	if len(cfg.MCP.Servers) == 0 {
		return "no MCP servers are configured\n"
	}
	var b strings.Builder
	for _, s := range cfg.MCP.Servers {
		state := "n/a"
		var issuer string
		var scopes []string
		var expiry time.Time
		var tokenPath string
		if s.IsHTTP() {
			switch s.Auth {
			case config.AuthOAuth:
				state = string(mcpauth.StateNone)
				if meta, err := store.Info(s.Name, s.URL); err == nil {
					state = string(meta.State)
					issuer = meta.Issuer
					scopes = meta.Scopes
					expiry = meta.Expiry
					tokenPath = meta.Path
				}
			case config.AuthBearer:
				state = "bearer"
			case config.AuthNone:
				state = "open"
			}
		}
		status := "configured"
		if s.Disabled {
			status = "disabled"
		}
		fmt.Fprintf(&b, "%s  %s  status: %s  auth: %s", s.Name, s.Transport, status, state)
		if issuer != "" {
			b.WriteString("  issuer: " + issuer)
		}
		if len(scopes) > 0 {
			b.WriteString("  scopes: " + strings.Join(scopes, " "))
		}
		if !expiry.IsZero() {
			b.WriteString("  expires: " + expiry.UTC().Format(time.RFC3339))
		}
		if tokenPath != "" && state != string(mcpauth.StateNone) {
			b.WriteString("  token: " + tokenPath)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// confirmRevokeCLI asks the operator to confirm a CLI revocation (§9). Only an
// explicit y or yes confirms; an empty answer, EOF, or anything else declines.
func confirmRevokeCLI(in io.Reader, out io.Writer, question string) (bool, error) {
	if _, err := fmt.Fprintf(out, "%s [y/N] ", question); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

// cliAuthCard is the terminal authorization card for `styx mcp auth`: it
// prints the card, then reads commands from the operator's input. "o" opens
// the authorization URL in a browser, an empty line cancels, and anything else
// is taken as a pasted redirect URL (§7).
type cliAuthCard struct {
	in   io.Reader
	out  io.Writer
	open func(string) error
}

func (c cliAuthCard) Show(card mcpauth.Card) (<-chan mcpauth.Action, func(), error) {
	actions := make(chan mcpauth.Action, 2)
	done := make(chan struct{})
	var once sync.Once
	closeFn := func() { once.Do(func() { close(done) }) }

	scopes := strings.Join(card.Scopes, " ")
	if scopes == "" {
		scopes = "none"
	}
	fmt.Fprintf(c.out, "authorize %s (server authorization)\n", card.Server)
	fmt.Fprintf(c.out, "  endpoint: %s\n", card.Endpoint)
	if card.Issuer != "" {
		fmt.Fprintf(c.out, "  issuer: %s\n", card.Issuer)
	}
	fmt.Fprintf(c.out, "  scopes: %s\n", scopes)
	fmt.Fprintf(c.out, "  open: %s\n", card.URL)
	fmt.Fprintf(c.out, "  waiting for the callback on %s\n", card.Redirect)
	fmt.Fprintln(c.out, "  type o to open the URL in a browser, paste the redirect URL, or press Enter to cancel")

	go func() {
		scanner := bufio.NewScanner(c.in)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			select {
			case <-done:
				return
			default:
			}
			switch {
			case line == "":
				select {
				case actions <- mcpauth.Action{Kind: mcpauth.ActionCancel}:
				case <-done:
				}
				return
			case line == "o" || line == "O":
				if err := c.open(card.URL); err != nil {
					fmt.Fprintf(c.out, "  %v\n", err)
				}
			default:
				select {
				case actions <- mcpauth.Action{Kind: mcpauth.ActionPaste, URL: line}:
				case <-done:
				}
				return
			}
		}
		// Input ended without an answer: treat it as a cancel so the flow
		// does not hang until the window closes.
		select {
		case actions <- mcpauth.Action{Kind: mcpauth.ActionCancel}:
		case <-done:
		}
	}()
	return actions, closeFn, nil
}
