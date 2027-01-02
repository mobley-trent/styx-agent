package app

import (
	"context"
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
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/agent"
	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/containerlayer"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/policy"
)

const proxyTestEngagement = `apiVersion: styx.engagement/v1
name: proxy-test
operator: eddy
targets:
  - 127.0.0.1
roe:
  exploit_allowed: false
  destructive_forbidden: true
`

// TestProxyToolsRegisteredAndGated proves the three proxy tools join every
// session's registry in both modes and that the rule table shapes their
// verdicts (docs/browser-and-proxy.md §6).
func TestProxyToolsRegisteredAndGated(t *testing.T) {
	// Safe mode: capture reads deny, replay prompts, and carrying no targets
	// means the rule table alone decides.
	safe, err := Build(context.Background(), buildOptions(t, t.TempDir(), fakemodel.New()))
	if err != nil {
		t.Fatalf("Build(safe) = %v", err)
	}
	defer func() { _ = safe.Close() }()
	for _, name := range agent.ProxyToolNames() {
		if _, ok := safe.Tools.Lookup(name); !ok {
			t.Errorf("safe registry is missing the %q proxy tool", name)
		}
	}
	for _, name := range []string{"proxy_history", "proxy_exchange"} {
		if got := safe.Engine.Decide(policy.Call{Tool: name}).Verdict; got != policy.VerdictDeny {
			t.Errorf("safe-mode %s verdict = %q, want deny", name, got)
		}
	}
	if got := safe.Engine.Decide(policy.Call{Tool: "proxy_replay"}).Verdict; got != policy.VerdictPrompt {
		t.Errorf("safe-mode proxy_replay verdict = %q, want prompt", got)
	}

	// Engagement mode: capture reads allow; replay allows only when its url
	// host is in scope, prompts out of scope, and is not exploit-class.
	dir := t.TempDir()
	engPath := writeFile(t, dir, "engagement.yaml", proxyTestEngagement)
	rt := &appFakeRuntime{}
	opts := buildOptions(t, dir, fakemodel.New())
	opts.Engagement = engPath
	opts.ContainerRuntime = func() (containerlayer.Runtime, error) { return rt, nil }
	opts.ContainerFirewall = appFakeFirewall{}
	opts.ContainerProxyAddr = "127.0.0.1:0"
	engaged, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build(engagement) = %v", err)
	}
	defer func() { _ = engaged.Close() }()
	for _, name := range agent.ProxyToolNames() {
		if _, ok := engaged.Tools.Lookup(name); !ok {
			t.Errorf("engagement registry is missing the %q proxy tool", name)
		}
	}
	for _, name := range []string{"proxy_history", "proxy_exchange"} {
		if got := engaged.Engine.Decide(policy.Call{Tool: name}); got.Verdict != policy.VerdictAllow {
			t.Errorf("engagement %s verdict = %q, want allow", name, got.Verdict)
		}
	}
	replay, ok := engaged.Tools.Lookup("proxy_replay")
	if !ok {
		t.Fatal("registry has no proxy_replay")
	}
	if replay.ExploitClass || replay.Destructive {
		t.Error("proxy_replay is tagged exploit-class or destructive; a replay is neither")
	}
	decide := func(rawURL string) policy.VerdictResult {
		t.Helper()
		return engaged.Engine.Decide(policy.Call{
			Tool:         "proxy_replay",
			ScopeTargets: replay.Targets(map[string]any{"url": rawURL}),
		})
	}
	if got := decide("http://127.0.0.1:8080/api"); got.Verdict != policy.VerdictAllow || got.Reason != policy.ReasonInScope {
		t.Errorf("in-scope replay = %v/%s, want allow/in-scope", got.Verdict, got.Reason)
	}
	if got := decide("http://198.51.100.9:8080/api"); got.Verdict != policy.VerdictPrompt || got.Reason != policy.ReasonOutOfScope {
		t.Errorf("out-of-scope replay = %v/%s, want prompt/out-of-scope", got.Verdict, got.Reason)
	}
}

// TestProxyToolsBeforeSessionStartDoNothing proves §4.6's lazy-start rule:
// with an engagement active and nothing executed yet, all three tools answer
// without starting the session, creating a capture directory, or resolving an
// id from another session's capture on disk.
func TestProxyToolsBeforeSessionStartDoNothing(t *testing.T) {
	dir := t.TempDir()
	engPath := writeFile(t, dir, "engagement.yaml", proxyTestEngagement)
	rt := &appFakeRuntime{}
	opts := buildOptions(t, dir, fakemodel.New())
	opts.Engagement = engPath
	opts.ContainerRuntime = func() (containerlayer.Runtime, error) { return rt, nil }
	opts.ContainerFirewall = appFakeFirewall{}
	opts.ContainerProxyAddr = "127.0.0.1:0"

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	// Another session's capture holds an id on disk: captures are per-session,
	// so that id still cannot exist in this one.
	otherDir := filepath.Join(dir, ".styx", "out", "captures", "other-session")
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	other := fmt.Sprintf(`{"kind":"exchange","id":"other-session-id","method":"GET","url":"http://127.0.0.1/x"}` + "\n")
	if err := os.WriteFile(filepath.Join(otherDir, "capture-1.jsonl"), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}

	history, _ := h.Tools.Lookup("proxy_history")
	out, err := history.Handler(context.Background(), map[string]any{"filter": "", "limit": float64(0)})
	if err != nil {
		t.Fatalf("proxy_history before start = %v, want an explicit empty result", err)
	}
	for _, want := range []string{"no capture exists", "has not started"} {
		if !strings.Contains(out, want) {
			t.Errorf("proxy_history before start = %q, want %q", out, want)
		}
	}

	exchange, _ := h.Tools.Lookup("proxy_exchange")
	if _, err := exchange.Handler(context.Background(), map[string]any{"id": "other-session-id"}); err == nil || !strings.Contains(err.Error(), "has not started") {
		t.Errorf("proxy_exchange before start = %v, want the named not-started error", err)
	}

	replay, _ := h.Tools.Lookup("proxy_replay")
	_, err = replay.Handler(context.Background(), map[string]any{
		"id": "other-session-id", "method": "", "url": "http://127.0.0.1:9/x", "headers_json": "", "body": "",
	})
	if err == nil || !strings.Contains(err.Error(), "has not started") {
		t.Errorf("proxy_replay before start = %v, want the named not-started error", err)
	}

	// No side effect: no container, no network, no listener, no capture dir.
	if len(rt.containers) != 0 || rt.networks != 0 {
		t.Errorf("runtime touched before start: containers=%d networks=%d", len(rt.containers), rt.networks)
	}
	if h.container.ProxyURL() != "" {
		t.Errorf("proxy listener started before the session: %q", h.container.ProxyURL())
	}
	captureDir := containerlayer.CapturePath(dir, h.SessionID())
	if _, err := os.Stat(captureDir); !os.IsNotExist(err) {
		t.Errorf("capture directory %s exists before start (err=%v)", captureDir, err)
	}
}

// TestHeadlessProxyReplayOutOfScopeIsNoOperatorDenial covers the headless half
// of §6: an engagement-mode proxy_history read is allowed and audited, while an
// out-of-scope proxy_replay is a prompt and therefore a no-operator denial that
// never reaches the proxy or starts the session.
func TestHeadlessProxyReplayOutOfScopeIsNoOperatorDenial(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "engagement.yaml", proxyTestEngagement)
	engPath := filepath.Join(dir, "engagement.yaml")
	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("c1", "proxy_history", `{"filter":"","limit":0}`)),
		fakemodel.ToolCalls(fakemodel.Call("c2", "proxy_replay", `{"id":"ex-1","method":"","url":"http://198.51.100.9/x","headers_json":"","body":""}`)),
		fakemodel.Text("done"),
	))
	var out, errOut strings.Builder
	opts := headlessOptions(t, dir, fake, "read and replay", &out, &errOut)
	opts.Engagement = engPath
	rt := &appFakeRuntime{}
	opts.ContainerRuntime = func() (containerlayer.Runtime, error) { return rt, nil }
	opts.ContainerFirewall = appFakeFirewall{}
	opts.ContainerProxyAddr = "127.0.0.1:0"

	err := Run(context.Background(), opts)
	var notClean *NotClean
	if !errors.As(err, &notClean) {
		t.Fatalf("Run() = %v, want *NotClean", err)
	}
	if notClean.Denied != 1 {
		t.Errorf("denied = %d, want 1", notClean.Denied)
	}
	if !strings.Contains(errOut.String(), "! deny proxy_replay (no operator: not permitted non-interactively)") {
		t.Errorf("stderr does not report the no-operator denial:\n%s", errOut.String())
	}
	if len(rt.containers) != 0 {
		t.Errorf("containers started = %d, want 0: the denied replay must not start the session", len(rt.containers))
	}

	byTool := map[string]audit.Record{}
	for _, rec := range readAuditRecords(t, dir) {
		if rec.Tool == "proxy_history" || rec.Tool == "proxy_replay" {
			byTool[rec.Tool] = rec
		}
	}
	if got := byTool["proxy_history"]; got.Verdict != audit.VerdictAllow || got.Mode != audit.ModeEngagement {
		t.Errorf("proxy_history audit = %s/%s, want allow in engagement mode", got.Verdict, got.Mode)
	}
	if got := byTool["proxy_replay"]; got.Verdict != audit.VerdictDeny || got.Reason != "no-operator" {
		t.Errorf("proxy_replay audit = %s/%s, want deny/no-operator", got.Verdict, got.Reason)
	}
}

// TestProxyToolsCaptureReplayAndRedaction is the §4.6 acceptance end to end
// against a loopback target: once the session starts, a captured exchange is
// listed and read redacted while the segment keeps real bytes, and replaying it
// with empty overrides still authenticates and records replay_of.
func TestProxyToolsCaptureReplayAndRedaction(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "denied")
			return
		}
		w.Header().Set("Set-Cookie", "session=set-cookie-secret")
		_, _ = io.WriteString(w, "authed")
	}))
	defer target.Close()

	dir := t.TempDir()
	engPath := writeFile(t, dir, "engagement.yaml", proxyTestEngagement)
	rt := &appFakeRuntime{}
	opts := buildOptions(t, dir, fakemodel.New())
	opts.Engagement = engPath
	opts.ContainerRuntime = func() (containerlayer.Runtime, error) { return rt, nil }
	opts.ContainerFirewall = appFakeFirewall{}
	opts.ContainerProxyAddr = "127.0.0.1:0"

	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	// The first exec starts the session, bringing up the proxy and capture.
	if _, err := h.container.Start(context.Background()); err != nil {
		t.Fatalf("start session = %v", err)
	}
	proxyURL, err := url.Parse(h.container.ProxyURL())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   10 * time.Second,
	}
	capturedURL := target.URL + "/api/users?token=query-secret"
	req, err := http.NewRequest(http.MethodGet, capturedURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer s3cret")
	req.Header.Set("Cookie", "sid=cookie-secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied Do() = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxied status = %d, want 200", resp.StatusCode)
	}

	history, _ := h.Tools.Lookup("proxy_history")
	out, err := history.Handler(context.Background(), map[string]any{
		"filter": "GET 127.0.0.1 /api/*", "limit": float64(10),
	})
	if err != nil {
		t.Fatalf("proxy_history = %v", err)
	}
	for _, secret := range []string{"s3cret", "cookie-secret", "query-secret"} {
		if strings.Contains(out, secret) {
			t.Errorf("proxy_history leaked %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "/api/users") {
		t.Errorf("proxy_history = %q, want the captured exchange", out)
	}
	id := h.container.Capture().History("", 1)[0].ID
	if !strings.Contains(out, id) {
		t.Errorf("proxy_history = %q, want the exchange id %q", out, id)
	}

	exchange, _ := h.Tools.Lookup("proxy_exchange")
	out, err = exchange.Handler(context.Background(), map[string]any{"id": id})
	if err != nil {
		t.Fatalf("proxy_exchange = %v", err)
	}
	for _, secret := range []string{"s3cret", "cookie-secret", "set-cookie-secret", "query-secret"} {
		if strings.Contains(out, secret) {
			t.Errorf("proxy_exchange leaked %q:\n%s", secret, out)
		}
	}
	for _, want := range []string{"Authorization: [redacted]", "Cookie: [redacted]", "Set-Cookie: [redacted]", "authed"} {
		if !strings.Contains(out, want) {
			t.Errorf("proxy_exchange = %q, want %q", out, want)
		}
	}

	// The segment on disk keeps the real bytes.
	segment := filepath.Join(containerlayer.CapturePath(dir, h.SessionID()), "capture-1.jsonl")
	//nolint:gosec // the capture path is the one the harness wrote in this test.
	disk, err := os.ReadFile(segment)
	if err != nil {
		t.Fatalf("read capture segment: %v", err)
	}
	for _, real := range []string{"Bearer s3cret", "sid=cookie-secret", "set-cookie-secret", "token=query-secret"} {
		if !strings.Contains(string(disk), real) {
			t.Errorf("capture on disk lost %q", real)
		}
	}

	// Replaying as captured with empty overrides (url is the explicit
	// destination) still authenticates, lands in the segment with replay_of,
	// and cites the segment in its receipt.
	replay, _ := h.Tools.Lookup("proxy_replay")
	out, err = replay.Handler(context.Background(), map[string]any{
		"id": id, "method": "", "url": capturedURL, "headers_json": "", "body": "",
	})
	if err != nil {
		t.Fatalf("proxy_replay = %v", err)
	}
	for _, want := range []string{"receipt: capture-1.jsonl#", "replay_of: " + id, "status: 200", "authed"} {
		if !strings.Contains(out, want) {
			t.Errorf("proxy_replay = %q, want %q", out, want)
		}
	}

	// The replay record is on disk with replay_of pointing at the source id,
	// and the newest history entry is the replay.
	exchanges := h.container.Capture().Exchanges()
	if len(exchanges) != 2 || exchanges[0].ReplayOf != id {
		t.Fatalf("captured exchanges = %+v, want a replay newest with replay_of %q", exchanges, id)
	}
	//nolint:gosec // the capture path is the one the harness wrote in this test.
	disk, err = os.ReadFile(segment)
	if err != nil {
		t.Fatalf("read capture segment after replay: %v", err)
	}
	var sawReplayOf bool
	for _, line := range strings.Split(strings.TrimSpace(string(disk)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var record struct {
			ReplayOf string `json:"replay_of"`
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode capture line: %v", err)
		}
		if record.ReplayOf == id {
			sawReplayOf = true
		}
	}
	if !sawReplayOf {
		t.Error("capture segment has no replay_of record for the replay")
	}
}
