package app

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/mobley-trent/styx-agent/internal/agent"
	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/config"
	"github.com/mobley-trent/styx-agent/internal/mcpauth"
	"github.com/mobley-trent/styx-agent/internal/mcpclient"
	"github.com/mobley-trent/styx-agent/internal/policy"
	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/tui"
)

// openURL opens an authorization URL in the operator's browser. It is a seam
// so tests never spawn a browser.
var openURL = openInBrowser

// openInBrowser opens raw with the platform opener and waits for it to start.
func openInBrowser(raw string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", raw) //nolint:gosec // the URL is the operator's own authorization URL.
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", raw) //nolint:gosec // as above.
	default:
		cmd = exec.Command("xdg-open", raw) //nolint:gosec // as above.
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("could not open a browser: %w", err)
	}
	return nil
}

// recordAuth writes one MCP authorization entry to the session audit trail
// (spec §7.5, docs/mcp-remote-and-oauth.md §6, §9). Fail closed: the caller
// refuses an authorization whose entry cannot be written.
func (h *Harness) recordAuth(entry audit.AuthEntry) error {
	h.mu.Lock()
	writer := h.audit
	mode := audit.ModeSafe
	if h.Mode == policy.ModeEngagement {
		mode = audit.ModeEngagement
	}
	h.mu.Unlock()
	if writer == nil {
		return errors.New("the audit trail is unavailable")
	}
	return writer.AppendAuth(entry, mode)
}

// tuiAuthCard is the TUI's authorization card surface: it sends the card to
// the live region through the harness's prompt sink, and closes it when the
// flow ends.
type tuiAuthCard struct{ h *Harness }

func (c tuiAuthCard) Show(card mcpauth.Card) (<-chan mcpauth.Action, func(), error) {
	if c.h == nil {
		return nil, nil, errors.New("an authorization needs an interactive terminal; run styx mcp auth " + card.Server)
	}
	c.h.mu.Lock()
	ask := c.h.ask
	c.h.mu.Unlock()
	if ask == nil {
		return nil, nil, errors.New("an authorization needs an interactive terminal; run styx mcp auth " + card.Server)
	}
	actions := make(chan mcpauth.Action, 2)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		choice, err := c.h.askOperator(ctx, tui.Prompt{
			Kind: tui.PromptAuthorize,
			Auth: &tui.AuthCard{
				Server:   card.Server,
				Endpoint: card.Endpoint,
				Issuer:   card.Issuer,
				Scopes:   card.Scopes,
				URL:      card.URL,
				Redirect: card.Redirect,
				Deadline: card.Deadline,
			},
		})
		if err != nil {
			return
		}
		switch {
		case choice == tui.ChoiceCancel:
			actions <- mcpauth.Action{Kind: mcpauth.ActionCancel}
		case strings.HasPrefix(choice, tui.ChoicePastePrefix):
			actions <- mcpauth.Action{Kind: mcpauth.ActionPaste, URL: strings.TrimPrefix(choice, tui.ChoicePastePrefix)}
		}
	}()
	closeFn := func() {
		cancel()
		c.h.mu.Lock()
		sink := c.h.ask
		c.h.mu.Unlock()
		if sink != nil {
			sink(tui.PromptMsg{Dismiss: true, Prompt: tui.Prompt{Kind: tui.PromptAuthorize}})
		}
	}
	return actions, closeFn, nil
}

// MCPServerInfo is one configured server as the `/mcp` panel and `styx mcp
// auth` render it (docs/mcp-remote-and-oauth.md §6, §13): transport, status,
// auth state, tool count, and the grant's expiry and scopes. It never carries
// a token value.
type MCPServerInfo struct {
	// Name is the configured server's name.
	Name string
	// Transport is stdio or http.
	Transport string
	// Disabled reports a server configured but not launched.
	Disabled bool
	// Status is the connection lifecycle state, empty when the manager never
	// started it.
	Status mcpclient.Status
	// Detail is the lifecycle note.
	Detail string
	// Tools is how many tools the server contributes.
	Tools int
	// Auth is the auth state label: "authorized", "expired", "none", "bearer"
	// (env token), "open" (auth: none), or "n/a" for stdio.
	Auth string
	// Issuer is the stored grant's issuer.
	Issuer string
	// Scopes are the stored grant's granted scopes.
	Scopes []string
	// Expiry is when the stored grant's access token expires.
	Expiry time.Time
	// TokenPath is where the stored grant lives.
	TokenPath string
}

// mcpServerInfo builds the panel row for one configured server.
func (h *Harness) mcpServerInfo(s config.MCPServer, statuses map[string]mcpclient.ServerStatus) MCPServerInfo {
	info := MCPServerInfo{
		Name:      s.Name,
		Transport: s.Transport,
		Disabled:  s.Disabled,
		Auth:      "n/a",
	}
	if st, ok := statuses[s.Name]; ok {
		info.Status = st.Status
		info.Detail = st.Detail
		info.Tools = st.Tools
	}
	if s.IsHTTP() {
		switch s.Auth {
		case config.AuthOAuth:
			if h.mcpAuth != nil {
				if meta, err := h.mcpAuth.Info(s.Name, s.URL); err == nil {
					info.Auth = string(meta.State)
					info.Issuer = meta.Issuer
					info.Scopes = meta.Scopes
					info.Expiry = meta.Expiry
					info.TokenPath = meta.Path
				}
			}
		case config.AuthBearer:
			info.Auth = "bearer"
		case config.AuthNone:
			info.Auth = "open"
		}
	}
	return info
}

// mcpServerInfos returns every configured server, in declaration order, with
// its lifecycle and stored authorization state (docs/mcp-remote-and-oauth.md
// §13: a server missing from the panel is a support question waiting to
// happen).
func (h *Harness) mcpServerInfos() []MCPServerInfo {
	statuses := make(map[string]mcpclient.ServerStatus)
	for _, st := range h.MCPServers() {
		statuses[st.Name] = st
	}
	servers := h.Config.MCP.Servers
	out := make([]MCPServerInfo, 0, len(servers))
	for _, s := range servers {
		out = append(out, h.mcpServerInfo(s, statuses))
	}
	return out
}

// mcpPanelText renders the `/mcp` panel (docs/mcp-remote-and-oauth.md §13):
// every configured server with transport, status, auth state, tool count,
// expiry, and scopes, plus how to authorize or revoke a remote grant.
func (h *Harness) mcpPanelText() string {
	infos := h.mcpServerInfos()
	if len(infos) == 0 {
		return "no MCP servers are configured (add them under mcp.servers in .styx/config.yaml)"
	}
	var b strings.Builder
	b.WriteString("mcp servers:")
	for _, info := range infos {
		fmt.Fprintf(&b, "\n  %-16s %s  %s  auth: %s  tools: %d", info.Name, info.Transport, mcpStatusLabel(info), info.Auth, info.Tools)
		if info.Issuer != "" {
			b.WriteString("  issuer: " + info.Issuer)
		}
		if len(info.Scopes) > 0 {
			b.WriteString("  scopes: " + strings.Join(info.Scopes, " "))
		}
		if !info.Expiry.IsZero() {
			b.WriteString("  expires: " + info.Expiry.UTC().Format(time.RFC3339))
		}
		if info.TokenPath != "" && info.Auth != string(mcpauth.StateNone) {
			b.WriteString("  token: " + info.TokenPath)
		}
	}
	b.WriteString("\n\nauthorize a remote OAuth server with /mcp authorize <server>")
	b.WriteString("\nrevoke a stored grant with /mcp revoke <server>, or every stored grant with /mcp revoke --all")
	return b.String()
}

// mcpStatusLabel renders a server's status for the panel and CLI listing.
func mcpStatusLabel(info MCPServerInfo) string {
	if info.Disabled {
		return "disabled"
	}
	if info.Status == "" {
		return "configured"
	}
	if info.Detail != "" && info.Status != mcpclient.StatusReady {
		return string(info.Status) + " (" + info.Detail + ")"
	}
	return string(info.Status)
}

// mcpCommand handles `/mcp`: the panel, authorize, and revoke.
func (h *Harness) mcpCommand(arg string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(arg))
	if len(fields) == 0 || fields[0] == "list" {
		return h.mcpPanelText(), nil
	}
	switch fields[0] {
	case "authorize":
		if len(fields) != 2 {
			return "", errors.New("usage: /mcp authorize <server>")
		}
		return h.startMCPAuthorize(fields[1])
	case "revoke":
		if len(fields) == 2 && fields[1] == "--all" {
			return h.revokeAllMCP()
		}
		if len(fields) != 2 {
			return "", errors.New("usage: /mcp revoke <server> | /mcp revoke --all")
		}
		return h.revokeMCP(fields[1])
	default:
		return "", fmt.Errorf("unknown /mcp subcommand %q; use /mcp, /mcp authorize <server>, or /mcp revoke <server>", fields[0])
	}
}

// configuredMCP finds one configured server by name.
func (h *Harness) configuredMCP(name string) (config.MCPServer, bool) {
	for _, s := range h.Config.MCP.Servers {
		if s.Name == name {
			return s, true
		}
	}
	return config.MCPServer{}, false
}

// startMCPAuthorize starts an operator-initiated authorization for one server
// (docs/mcp-remote-and-oauth.md §5, §7). The flow runs on its own goroutine,
// because it waits on a card the TUI's update loop paints; it returns at once,
// and the lifecycle event reports the outcome.
func (h *Harness) startMCPAuthorize(name string) (string, error) {
	srv, ok := h.configuredMCP(name)
	if !ok {
		return "", fmt.Errorf("no MCP server named %q in the config", name)
	}
	if !srv.IsHTTP() || srv.Auth != config.AuthOAuth {
		return "", fmt.Errorf("server %q is not an OAuth remote server; only an auth: %s HTTP server needs authorization", name, config.AuthOAuth)
	}
	if h.mcpAuth == nil {
		return "", errors.New("no authorization store is available")
	}
	go h.runMCPAuthorize(context.Background(), srv)
	return fmt.Sprintf("authorizing %s: follow the authorization card (open the URL or paste the redirect)", name), nil
}

// runMCPAuthorize runs one flow and re-discovers the server on success. It is
// the TUI's asynchronous path; the blocking half lives in authorizeMCP.
func (h *Harness) runMCPAuthorize(ctx context.Context, srv config.MCPServer) {
	if err := h.authorizeMCP(ctx, srv); err != nil {
		h.markMCPAuthFailed(srv.Name, err.Error())
		return
	}
	h.rediscoverMCP(ctx, srv.Name)
}

// authorizeMCP runs the flow synchronously with the TUI authorization card.
func (h *Harness) authorizeMCP(ctx context.Context, srv config.MCPServer) error {
	flow := mcpauth.Flow{
		Store:    h.mcpAuth,
		Server:   srv.Name,
		URL:      srv.URL,
		ClientID: srv.ClientID,
		Card:     tuiAuthCard{h: h},
	}
	return flow.Authorize(ctx)
}

// rediscoverMCP reconnects one server so its newly granted tools register in
// the session (docs/mcp-remote-and-oauth.md §7). A server this session never
// started still reconnects through the manager's configured set.
func (h *Harness) rediscoverMCP(ctx context.Context, name string) {
	h.mu.Lock()
	manager := h.mcp
	h.mu.Unlock()
	if manager == nil {
		return
	}
	if !manager.Reconnect(ctx, name) {
		return
	}
	h.refreshMCPTools()
}

// markMCPAuthFailed records a failed flow on the manager so its state shows in
// the panel and the stream (§9).
func (h *Harness) markMCPAuthFailed(name, detail string) {
	h.mu.Lock()
	manager := h.mcp
	h.mu.Unlock()
	if manager != nil {
		manager.MarkAuthFailed(name, detail)
		return
	}
	h.emitMCPStatus(name, mcpclient.StatusAuthFailed, detail)
}

// emitMCPStatus emits one MCP lifecycle event when no manager exists to do it.
func (h *Harness) emitMCPStatus(name string, status mcpclient.Status, detail string) {
	h.emit(sessions.Event{Kind: sessions.KindMCP, Server: name, Status: string(status), Detail: detail})
}

// refreshMCPTools rebuilds the session tool registry from the manager's
// current tools, keeping every non-MCP tool in place. Every call still passes
// the policy engine and audit (spec §5.3): the gate was never a one-time
// admission of a tool set.
func (h *Harness) refreshMCPTools() {
	h.mu.Lock()
	mcp := h.mcp
	old := h.Tools
	loop := h.Loop
	runner := h.subagents
	h.mu.Unlock()
	if mcp == nil || old == nil {
		return
	}
	selection := h.packSelection()
	var tools []agent.Tool
	for _, name := range old.Names() {
		if _, _, isMCP := mcpclient.SplitName(name); isMCP {
			continue
		}
		if t, ok := old.Lookup(name); ok {
			tools = append(tools, t)
		}
	}
	mcpTools := h.mcpTools(mcp)
	applyPackTags(mcpTools, selection)
	tools = append(tools, mcpTools...)
	reg, err := agent.NewRegistry(tools...)
	if err != nil {
		return
	}
	h.mu.Lock()
	h.Tools = reg
	loop = h.Loop
	h.mu.Unlock()
	if loop != nil {
		loop.SetTools(reg)
	}
	if runner != nil {
		runner.SetRegistry(reg)
	}
}

// confirmRevoke asks the operator to confirm a local revocation through a
// confirmation card (not a permission prompt, §9). No live operator or a
// decline answers false, so a grant is never silently deleted.
func (h *Harness) confirmRevoke(text string) (bool, error) {
	choice, err := h.askOperator(context.Background(), tui.Prompt{
		Kind:    tui.PromptConfirm,
		Confirm: &tui.ConfirmCard{Text: text},
	})
	if err != nil {
		return false, err
	}
	return choice == tui.ChoiceYes, nil
}

// revokeMCP deletes one server's stored grant after confirmation, audited
// (docs/mcp-remote-and-oauth.md §9). Revocation is local: the token remains
// valid at the issuer until it expires or is revoked there.
func (h *Harness) revokeMCP(name string) (string, error) {
	srv, ok := h.configuredMCP(name)
	if !ok {
		return "", fmt.Errorf("no MCP server named %q in the config", name)
	}
	if !srv.IsHTTP() || srv.Auth != config.AuthOAuth {
		return "", fmt.Errorf("server %q has no stored OAuth authorization (auth: %s)", name, srv.Auth)
	}
	if h.mcpAuth == nil {
		return "", errors.New("no authorization store is available")
	}
	info, err := h.mcpAuth.Info(srv.Name, srv.URL)
	if err != nil {
		return "", err
	}
	if info.State == mcpauth.StateNone {
		return "", fmt.Errorf("no stored authorization for MCP server %q", name)
	}
	yes, err := h.confirmRevoke(fmt.Sprintf("revoke the stored authorization for %s? (local only: the token stays valid at the issuer until it expires or is revoked there)", name))
	if err != nil {
		return "", err
	}
	if !yes {
		return "revocation cancelled; nothing was deleted", nil
	}
	if _, err := h.mcpAuth.Revoke(srv.Name, srv.URL); err != nil {
		return "", err
	}
	return fmt.Sprintf("revoked the stored authorization for %s (local only: the token stays valid at the issuer until it expires or is revoked there)", name), nil
}

// revokeAllMCP deletes every stored MCP authorization for the user after
// confirmation, audited (docs/mcp-remote-and-oauth.md §9).
func (h *Harness) revokeAllMCP() (string, error) {
	if h.mcpAuth == nil {
		return "", errors.New("no authorization store is available")
	}
	yes, err := h.confirmRevoke("revoke every stored MCP authorization for this user? (local only: tokens stay valid at their issuers until they expire or are revoked there)")
	if err != nil {
		return "", err
	}
	if !yes {
		return "revocation cancelled; nothing was deleted", nil
	}
	revoked, err := h.mcpAuth.RevokeAll()
	if err != nil {
		return "", err
	}
	if len(revoked) == 0 {
		return "no stored MCP authorizations to revoke", nil
	}
	return fmt.Sprintf("revoked %d stored MCP authorization(s) (local only: tokens stay valid at their issuers until they expire or are revoked there)", len(revoked)), nil
}
