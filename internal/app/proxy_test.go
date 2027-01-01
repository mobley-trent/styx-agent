package app

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/containerlayer"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
)

// TestEngagementSessionTrustsTheProxyAndCapturesEgress covers the activation
// half of docs/browser-and-proxy.md §4.2, §4.4 and §7: an engagement session
// carries the CA mount, the proxy environment, and a capture under the project
// tree, its decisions reach the audit trail, and /mode safe stops the listener
// and flushes the capture.
func TestEngagementSessionTrustsTheProxyAndCapturesEgress(t *testing.T) {
	dir := t.TempDir()
	engPath := writeFile(t, dir, "engagement.yaml", inSessionEngagement)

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

	// The session starts lazily, on the first exec; starting it is what brings
	// the proxy, the CA trust, and the capture up.
	if _, err := h.container.Start(context.Background()); err != nil {
		t.Fatalf("start session = %v", err)
	}

	proxyURL := h.container.ProxyURL()
	if proxyURL == "" {
		t.Fatal("engagement session has no egress proxy")
	}
	capture := h.container.Capture()
	if capture == nil {
		t.Fatal("engagement session kept no capture")
	}

	if len(rt.containers) != 1 {
		t.Fatalf("containers = %d, want 1", len(rt.containers))
	}
	spec := rt.containers[0]
	if !strings.Contains(strings.Join(spec.Binds, " "), containerlayer.ContainerCAPath) {
		t.Errorf("container binds = %v, want the read-only CA mount", spec.Binds)
	}
	if !strings.Contains(strings.Join(spec.Env, " "), "HTTPS_PROXY="+proxyURL) {
		t.Errorf("container env = %v, want the proxy settings", spec.Env)
	}

	segment := filepath.Join(containerlayer.CapturePath(dir, h.SessionID()), "capture-1.jsonl")
	if _, err := os.Stat(segment); err != nil {
		t.Errorf("capture segment: %v", err)
	}

	// Decisions are audited; traffic is not (§9).
	events := proxyEvents(readAuditRecords(t, dir))
	for _, want := range []string{"ca-create", "proxy-start", "ca-install"} {
		if !events[want] {
			t.Errorf("audit events = %v, want the %q decision", events, want)
		}
	}
	for _, rec := range readAuditRecords(t, dir) {
		if rec.Kind != audit.KindProxy {
			continue
		}
		if rec.Verdict != "" {
			t.Errorf("proxy record %+v carries verdict %q, want none", rec, rec.Verdict)
		}
		if rec.Tool != "" || rec.Params != nil {
			t.Errorf("proxy record %+v carries tool/params, want a non-verdict entry", rec)
		}
		if rec.Mode != audit.ModeEngagement {
			t.Errorf("proxy record mode = %q, want engagement", rec.Mode)
		}
		if rec.Isolation != audit.IsolationContainer {
			t.Errorf("proxy record isolation = %q, want container", rec.Isolation)
		}
	}

	// An out-of-scope proxied request writes exactly one scope-denial naming
	// the host and reason, with no traffic and no credential in the JSONL.
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "http://192.0.2.99:80/secret?token=leak", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer header-secret")
	req.Header.Set("Cookie", "sid=cookie-secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("out-of-scope request = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("out-of-scope response = %d, want 403", resp.StatusCode)
	}
	var denials []audit.Record
	for _, rec := range readAuditRecords(t, dir) {
		if rec.Kind == audit.KindProxy && rec.Event == "scope-denial" {
			denials = append(denials, rec)
		}
	}
	if len(denials) != 1 {
		t.Fatalf("scope-denial records = %d, want 1", len(denials))
	}
	if denials[0].Host != "192.0.2.99" || denials[0].Reason != "out-of-scope" || denials[0].Verdict != "" {
		t.Errorf("denial record = %+v, want 192.0.2.99 out-of-scope with no verdict", denials[0])
	}
	//nolint:gosec // the audit path is the one the harness wrote in this test.
	rawAudit, err := os.ReadFile(filepath.Join(dir, audit.SessionFileName(pinnedNow(t))))
	if err != nil {
		t.Fatalf("read audit trail: %v", err)
	}
	for _, leak := range []string{"token=leak", "header-secret", "cookie-secret", "/secret"} {
		if strings.Contains(string(rawAudit), leak) {
			t.Errorf("audit JSONL carried traffic %q:\n%s", leak, rawAudit)
		}
	}

	if _, err := h.command("mode", "safe"); err != nil {
		t.Fatalf("/mode safe = %v", err)
	}
	if _, err := capture.Write(containerlayer.Exchange{ID: "after-teardown"}); err == nil {
		t.Error("the capture is still writable after /mode safe; teardown must flush it")
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy URL %q: %v", proxyURL, err)
	}
	if _, err := net.DialTimeout("tcp", u.Host, 500*time.Millisecond); err == nil {
		t.Errorf("proxy at %s outlived the session", u.Host)
	}
	if !proxyEvents(readAuditRecords(t, dir))["proxy-stop"] {
		t.Error("teardown was not recorded as a proxy-stop decision")
	}
}

// proxyEvents is the set of proxy events the audit trail carries.
func proxyEvents(records []audit.Record) map[string]bool {
	events := map[string]bool{}
	for _, record := range records {
		if record.Kind == audit.KindProxy {
			events[record.Event] = true
		}
	}
	return events
}
