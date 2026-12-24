package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/mcpclient"
	"github.com/mobley-trent/styx-agent/internal/mcpclient/fakeserver"
	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/policy"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

// nmapSchema is the scan server's input schema: target required, strict.
var nmapSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"target": map[string]any{"type": "string"},
	},
	"required":             []any{"target"},
	"additionalProperties": false,
}

func TestMCPToolFollowsNormativeOrder(t *testing.T) {
	dir := t.TempDir()
	// The MCP family is pre-authorized for the session so the test asserts
	// the flow, not the prompt; the policy gate still resolves each call.
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"permissions:\n  rules:\n    - tool: mcp__*\n      action: allow\n"+
			"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n")

	server := fakeserver.New("nmap")
	server.AddTool("scan", "Run an nmap scan against a target.", nmapSchema)
	server.SetHandler(func(_ context.Context, _ string, args map[string]any) (string, error) {
		return "nmap: " + args["target"].(string) + " is up", nil
	})

	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("m1", "mcp__nmap__scan", `{"target":"10.0.0.5"}`)),
		fakemodel.Text("the target is up"),
	))

	opts := buildOptions(t, dir, fake)
	opts.MCPConnector = server.Connector()

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	// The MCP tool is an ordinary registry member.
	if _, ok := h.Tools.Lookup("mcp__nmap__scan"); !ok {
		t.Fatal("the session registry has no mcp__nmap__scan tool")
	}

	if err := h.Submit(context.Background(), "scan 10.0.0.5"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}

	// The tool result is the server's rendered output.
	var result string
	for _, m := range h.Messages() {
		if m.Role == model.RoleTool && m.ToolCallID == "m1" {
			result = m.Content
		}
	}
	if result != "nmap: 10.0.0.5 is up" {
		t.Errorf("tool result = %q, want the MCP server's output", result)
	}

	// Normative order: the call was validated, decided, and audited before
	// dispatch. The audit trail records it with the policy verdict.
	events, err := h.sessions.Replay(dir, h.SessionID())
	if err != nil {
		t.Fatalf("Replay() = %v", err)
	}
	var called bool
	for _, ev := range events {
		if ev.Kind == sessions.KindToolCall && ev.Tool == "mcp__nmap__scan" {
			called = true
			if ev.Verdict == "" {
				t.Error("the tool_call event carries no verdict")
			}
		}
	}
	if !called {
		t.Error("the MCP tool call was not persisted as a tool_call event")
	}

	// The lifecycle is persisted too: connecting then ready.
	var ready bool
	for _, ev := range events {
		if ev.Kind == sessions.KindMCP && ev.Server == "nmap" && ev.Status == string(mcpclient.StatusReady) {
			ready = true
		}
	}
	if !ready {
		t.Error("no ready MCP lifecycle event was persisted")
	}
}

func TestMCPMalformedArgumentsAreRepairedNotPassedThrough(t *testing.T) {
	dir := t.TempDir()
	// No permission rule: the engine prompts, and the deny-by-default
	// prompter refuses, so nothing reaches the server even if validation
	// passed. The assertion below is that validation catches it first.
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n")

	server := fakeserver.New("nmap")
	server.AddTool("scan", "Run an nmap scan against a target.", nmapSchema)
	var sawCall bool
	server.SetHandler(func(_ context.Context, _ string, _ map[string]any) (string, error) {
		sawCall = true
		return "should not run", nil
	})

	// The model emits a call missing the required "target" property.
	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("m1", "mcp__nmap__scan", `{"scan_type":"syn"}`)),
		fakemodel.Text("I need the target"),
	))

	opts := buildOptions(t, dir, fake)
	opts.MCPConnector = server.Connector()

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if err := h.Submit(context.Background(), "scan it"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}

	if sawCall {
		t.Error("the malformed call reached the MCP server; the harness must validate first")
	}
	// The model received a structured repair, not a silent pass-through.
	var repaired bool
	for _, m := range h.Messages() {
		if m.Role == model.RoleTool && m.ToolCallID == "m1" && strings.Contains(m.Content, "target") {
			repaired = true
		}
	}
	if !repaired {
		t.Error("the model was not told its MCP arguments were invalid")
	}
}

func TestMCPToolFailureIsVisibleNotFatal(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"permissions:\n  rules:\n    - tool: mcp__*\n      action: allow\n"+
			"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n")

	server := fakeserver.New("nmap")
	server.AddTool("scan", "Run an nmap scan against a target.", nmapSchema)
	server.SetHandler(func(_ context.Context, _ string, _ map[string]any) (string, error) {
		return "", errors.New("the scan binary crashed")
	})

	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("m1", "mcp__nmap__scan", `{"target":"10.0.0.5"}`)),
		fakemodel.Text("the scan failed, I will try another approach"),
	))

	opts := buildOptions(t, dir, fake)
	opts.MCPConnector = server.Connector()

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	// The loop does not crash: the failure is a tool result the model sees.
	if err := h.Submit(context.Background(), "scan 10.0.0.5"); err != nil {
		t.Fatalf("Submit() = %v, want the turn to complete with a tool-level failure", err)
	}
	var failure string
	for _, m := range h.Messages() {
		if m.Role == model.RoleTool && m.ToolCallID == "m1" {
			failure = m.Content
		}
	}
	if !strings.Contains(failure, "scan binary crashed") {
		t.Errorf("tool result = %q, want the server failure surfaced to the model", failure)
	}
}

func TestMCPLaunchFailureIsVisibleAndNonFatal(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: ghidra\n      command: ghidra-mcp\n")

	fake := fakemodel.New(fakemodel.WithTurns(fakemodel.Text("no tools needed")))

	opts := buildOptions(t, dir, fake)
	opts.MCPConnector = fakeserver.FailingConnector(errors.New("executable not found"))

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v, want a non-fatal launch failure", err)
	}
	defer func() { _ = h.Close() }()

	if _, ok := h.Tools.Lookup("mcp__ghidra__anything"); ok {
		t.Error("a failed server contributed a tool")
	}

	// The failure is visible in the status the TUI renders.
	var status string
	for _, s := range h.MCPServers() {
		if s.Name == "ghidra" {
			status = string(s.Status)
		}
	}
	if status != string(mcpclient.StatusFailed) {
		t.Errorf("ghidra status = %q, want failed", status)
	}

	// And the session still works.
	if err := h.Submit(context.Background(), "hello"); err != nil {
		t.Fatalf("Submit() = %v, want the session to keep working", err)
	}
}

func TestMCPNotRelaunchedOnModeSwitch(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n")

	var mu sync.Mutex
	connects := 0
	server := fakeserver.New("nmap")
	server.AddTool("scan", "Run an nmap scan against a target.", nmapSchema)
	base := server.Connector()
	countingConnector := func(ctx context.Context, srv mcpclient.Server) (*mcp.ClientSession, error) {
		mu.Lock()
		connects++
		mu.Unlock()
		return base(ctx, srv)
	}

	fake := fakemodel.New()
	opts := buildOptions(t, dir, fake)
	opts.MCPConnector = countingConnector

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	// A mode switch rebuilds the registry and loop; it must not relaunch the
	// MCP servers (their tools are re-gated per call by the new engine).
	if err := h.ActivateEngagement(context.Background(), engagementFixture); err != nil {
		t.Fatalf("ActivateEngagement() = %v", err)
	}
	if err := h.Deactivate(); err != nil {
		t.Fatalf("Deactivate() = %v", err)
	}

	mu.Lock()
	got := connects
	mu.Unlock()
	if got != 1 {
		t.Errorf("server connects = %d, want 1 (no relaunch on mode switch)", got)
	}

	// The tool is still registered after the switches.
	if _, ok := h.Tools.Lookup("mcp__nmap__scan"); !ok {
		t.Error("mcp__nmap__scan is missing after a mode switch")
	}
}

// mcpEngagement scopes the session to 10.0.0.0/24 so MCP scope checks can be
// exercised end to end (issue #27, §5.5, §6.2).
const mcpEngagement = `apiVersion: styx.engagement/v1
name: mcp-scope
operator: eddy
expires: 2026-12-31T23:59:59Z
targets:
  - 10.0.0.0/24
roe:
  exploit_allowed: false
  destructive_forbidden: true
`

// TestMCPToolInScopeAutoAllows proves an in-scope MCP call passes the same
// scope gate as a built-in: engagement mode auto-allows it, and the audit
// records the in-scope reason rather than falling back to the rule table.
func TestMCPToolInScopeAutoAllows(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n")
	engPath := writeFile(t, dir, "engagement.yaml", mcpEngagement)

	server := fakeserver.New("nmap")
	server.AddTool("scan", "Run an nmap scan against a target.", nmapSchema)
	server.SetHandler(func(_ context.Context, _ string, args map[string]any) (string, error) {
		return "nmap: " + args["target"].(string) + " is up", nil
	})

	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("m1", "mcp__nmap__scan", `{"target":"10.0.0.5"}`)),
		fakemodel.Text("the target is up"),
	))

	opts := buildOptions(t, dir, fake)
	opts.Engagement = engPath
	opts.MCPConnector = server.Connector()

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	// No permission rule and the deny-by-default prompter: the call runs only
	// because scope auto-allowed it.
	if err := h.Submit(context.Background(), "scan 10.0.0.5"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}
	var result string
	for _, m := range h.Messages() {
		if m.Role == model.RoleTool && m.ToolCallID == "m1" {
			result = m.Content
		}
	}
	if result != "nmap: 10.0.0.5 is up" {
		t.Errorf("tool result = %q, want the in-scope call to have run", result)
	}

	records := readAuditRecords(t, dir)
	var sawInScope bool
	for _, rec := range records {
		if rec.Tool == "mcp__nmap__scan" {
			if rec.Verdict != audit.VerdictAllow || rec.Reason != string(policy.ReasonInScope) {
				t.Errorf("audit verdict = %q/%s, want allow/in-scope", rec.Verdict, rec.Reason)
			}
			sawInScope = true
		}
	}
	if !sawInScope {
		t.Error("no audit record for the in-scope MCP call")
	}
}

// TestMCPToolOutOfScopeIsGated proves an out-of-scope MCP call never reaches
// the server under the default deny prompter, and is not auto-allowed by an
// MCP-family allow rule (§6.1: a project allow cannot weaken a scope check).
func TestMCPToolOutOfScopeIsGated(t *testing.T) {
	dir := t.TempDir()
	// The mcp__* allow rule must not widen the scope check.
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"permissions:\n  rules:\n    - tool: mcp__*\n      action: allow\n"+
			"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n")
	engPath := writeFile(t, dir, "engagement.yaml", mcpEngagement)

	server := fakeserver.New("nmap")
	server.AddTool("scan", "Run an nmap scan against a target.", nmapSchema)
	var sawCall bool
	server.SetHandler(func(_ context.Context, _ string, _ map[string]any) (string, error) {
		sawCall = true
		return "should not run", nil
	})

	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("m1", "mcp__nmap__scan", `{"target":"203.0.113.9"}`)),
		fakemodel.Text("that target is out of scope"),
	))

	opts := buildOptions(t, dir, fake)
	opts.Engagement = engPath
	opts.MCPConnector = server.Connector()

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if err := h.Submit(context.Background(), "scan 203.0.113.9"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}
	if sawCall {
		t.Error("an out-of-scope MCP call reached the server; scope must gate it")
	}

	records := readAuditRecords(t, dir)
	var sawDeny bool
	for _, rec := range records {
		if rec.Tool == "mcp__nmap__scan" {
			if rec.Verdict != audit.VerdictDeny {
				t.Errorf("audit verdict = %q/%s, want deny", rec.Verdict, rec.Reason)
			}
			sawDeny = true
		}
	}
	if !sawDeny {
		t.Error("no audit record for the out-of-scope MCP call")
	}
}

func TestMCPDisabledServerIsNotLaunched(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n      disabled: true\n")

	fake := fakemodel.New()
	opts := buildOptions(t, dir, fake)

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if len(h.MCPServers()) != 0 {
		t.Errorf("MCPServers() = %+v, want none for a disabled server", h.MCPServers())
	}
}

// TestMCPRemoteAuthRequiredIsVisibleAndNonFatal covers
// docs/mcp-remote-and-oauth.md §5: a remote server that answers 401 comes up
// auth_required, the session proceeds, and nothing opens a browser on the
// operator's behalf.
func TestMCPRemoteAuthRequiredIsVisibleAndNonFatal(t *testing.T) {
	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authServer.Close()

	dir := t.TempDir()
	// Plain http is accepted on a loopback host (§2), which is what httptest
	// listens on.
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: vendor\n      url: "+authServer.URL+"\n")

	fake := fakemodel.New(fakemodel.WithTurns(fakemodel.Text("no tools needed")))

	opts := buildOptions(t, dir, fake)
	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v, want the session to start without authorization", err)
	}
	defer func() { _ = h.Close() }()

	var status, detail string
	for _, s := range h.MCPServers() {
		if s.Name == "vendor" {
			status, detail = string(s.Status), s.Detail
		}
	}
	if status != string(mcpclient.StatusAuthRequired) {
		t.Fatalf("vendor status = %q, want auth_required", status)
	}
	if !strings.Contains(detail, "needs authorization") || !strings.Contains(detail, "styx mcp auth vendor") || !strings.Contains(detail, "/mcp") {
		t.Errorf("detail = %q, want it to say the server needs authorization and name the fix", detail)
	}

	// The lifecycle event is persisted for the stream and the session record.
	events, err := h.sessions.Replay(dir, h.SessionID())
	if err != nil {
		t.Fatalf("Replay() = %v", err)
	}
	var reported bool
	for _, ev := range events {
		if ev.Kind == sessions.KindMCP && ev.Server == "vendor" && ev.Status == string(mcpclient.StatusAuthRequired) {
			reported = true
		}
	}
	if !reported {
		t.Error("no auth_required MCP lifecycle event was persisted")
	}

	// The session still works.
	if err := h.Submit(context.Background(), "hello"); err != nil {
		t.Fatalf("Submit() = %v, want the turn to complete", err)
	}
}

// TestMCPHeadlessReportsAuthRequiredWithoutAuthorizing covers §8: no flow runs
// under -n, the server reports auth_required, and the run proceeds with no new
// exit code.
func TestMCPHeadlessReportsAuthRequiredWithoutAuthorizing(t *testing.T) {
	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authServer.Close()

	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: vendor\n      url: "+authServer.URL+"\n")

	fake := fakemodel.New(fakemodel.WithTurns(fakemodel.Text("done")))
	var out, errOut strings.Builder
	opts := headlessOptions(t, dir, fake, "scan nothing", &out, &errOut)

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v, want a non-interactive run to start", err)
	}
	var status string
	for _, s := range h.MCPServers() {
		if s.Name == "vendor" {
			status = string(s.Status)
		}
	}
	_ = h.Close()
	if status != string(mcpclient.StatusAuthRequired) {
		t.Fatalf("vendor status = %q, want auth_required under -n", status)
	}

	// The run proceeds: an un-authorized server is an unavailable tool, not a
	// refused session.
	if err := Run(context.Background(), opts); err != nil {
		t.Fatalf("Run() = %v, want the run to proceed", err)
	}
	if strings.Contains(errOut.String(), "authorize") {
		t.Errorf("stderr = %q, want no authorization prompt under -n", errOut.String())
	}
}

// TestStartupMCPTransitionsReachALateFrontEnd pins the live stream's opening:
// the TUI and the headless printer attach after Build, and Build is what
// connects the MCP servers. The connect transitions must reach that front end
// in order, not only the session log (§5.5). A transition that lands while the
// earlier ones are still replaying must not overtake them.
func TestStartupMCPTransitionsReachALateFrontEnd(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n")

	server := fakeserver.New("nmap")
	server.AddTool("scan", "Run an nmap scan against a target.", nmapSchema)

	opts := buildOptions(t, dir, fakemodel.New(fakemodel.WithTurns(fakemodel.Text("idle"))))
	opts.MCPConnector = server.Connector()

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	// No UI is attached yet, as in a real start: Build ran the connections.
	var got []sessions.Event
	h.setUI(func(ev sessions.Event) {
		if ev.Kind != sessions.KindMCP {
			return
		}
		got = append(got, ev)
		if len(got) == 1 {
			// The server drops while the held connect line is still being
			// delivered: the live event must land after the held ones, not
			// inside them.
			h.emit(sessions.Event{Kind: sessions.KindMCP, Server: "nmap", Status: string(mcpclient.StatusClosed)})
		}
	})

	want := []string{
		string(mcpclient.StatusConnecting),
		string(mcpclient.StatusReady),
		string(mcpclient.StatusClosed),
	}
	if len(got) != len(want) {
		t.Fatalf("startup events = %v, want the %d transitions %v", got, len(want), want)
	}
	for i, ev := range got {
		if ev.Server != "nmap" || ev.Status != want[i] {
			t.Errorf("event %d = %+v, want nmap %q", i, ev, want[i])
		}
	}
	if got[1].Detail != "1 tool(s)" {
		t.Errorf("ready detail = %q, want the tool count", got[1].Detail)
	}

	// Delivery is live after the hold drains, once per event.
	h.emit(sessions.Event{Kind: sessions.KindMCP, Server: "nmap", Status: string(mcpclient.StatusFailed)})
	if len(got) != 4 || got[3].Status != string(mcpclient.StatusFailed) {
		t.Errorf("after attach = %v, want one live failed event", got)
	}
}

// TestStartupMCPLaunchFailureReachesALateFrontEnd pins the failing half of the
// startup replay: a server that never launches is a `failed` line for the first
// front end, with the reason, and not only a line in the session log (§5.5,
// §9). The real stdio connector runs, so the launch itself fails.
func TestStartupMCPLaunchFailureReachesALateFrontEnd(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: vendor\n      command: /nonexistent-mcp-server-xyz\n")

	opts := buildOptions(t, dir, fakemodel.New(fakemodel.WithTurns(fakemodel.Text("idle"))))

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v, want a failed launch to start the session", err)
	}
	defer func() { _ = h.Close() }()

	// No UI is attached yet, as in a real start: the launch already failed.
	var got []sessions.Event
	h.setUI(func(ev sessions.Event) {
		if ev.Kind == sessions.KindMCP {
			got = append(got, ev)
		}
	})

	if len(got) != 2 {
		t.Fatalf("startup events = %v, want connecting then failed", got)
	}
	if got[0].Server != "vendor" || got[0].Status != string(mcpclient.StatusConnecting) {
		t.Errorf("event 0 = %+v, want vendor connecting", got[0])
	}
	if got[1].Server != "vendor" || got[1].Status != string(mcpclient.StatusFailed) {
		t.Fatalf("event 1 = %+v, want vendor failed", got[1])
	}
	if !strings.Contains(got[1].Detail, "launch failed") || !strings.Contains(got[1].Detail, "no such file") {
		t.Errorf("failed detail = %q, want the launch failure reason", got[1].Detail)
	}
}

// TestMCPHeadlessDeniesTheDefaultVerdict pins the unchanged gate: with no
// overlay rule, an mcp__* call is denied in a headless run and never reaches
// the server (§10, ADR-0019).
func TestMCPHeadlessDeniesTheDefaultVerdict(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"mcp:\n  servers:\n    - name: nmap\n      command: nmap-mcp\n")

	server := fakeserver.New("nmap")
	server.AddTool("scan", "Run an nmap scan against a target.", nmapSchema)
	var sawCall bool
	server.SetHandler(func(_ context.Context, _ string, _ map[string]any) (string, error) {
		sawCall = true
		return "should not run", nil
	})

	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("m1", "mcp__nmap__scan", `{"target":"10.0.0.5"}`)),
		fakemodel.Text("the call was denied"),
	))
	var out, errOut strings.Builder
	opts := headlessOptions(t, dir, fake, "scan 10.0.0.5", &out, &errOut)
	opts.MCPConnector = server.Connector()

	err := Run(context.Background(), opts)
	var notClean *NotClean
	if !errors.As(err, &notClean) {
		t.Fatalf("Run() = %v, want the denied prompt reported", err)
	}
	if notClean.Denied != 1 {
		t.Errorf("denied = %d, want 1", notClean.Denied)
	}
	if sawCall {
		t.Error("an mcp__* call reached the server without an allow rule")
	}
}
