package audit

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

// TestAppendAuthEntryIsItsOwnKind pins the auth entry shape: a distinct kind
// with the action as its event, carrying server, issuer, scopes, and expiry,
// with no verdict, no tool call, and no value.
func TestAppendAuthEntryIsItsOwnKind(t *testing.T) {
	var sink bytes.Buffer
	w := NewWriter(&sink, WithClock(fixedClock(t)))
	expiry := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if err := w.AppendAuth(AuthEntry{
		Action: AuthRefresh,
		Server: "vendor",
		Issuer: "https://auth.vendor.example",
		Scopes: []string{"mcp:tools"},
		Expiry: expiry,
	}, ModeEngagement); err != nil {
		t.Fatalf("AppendAuth() = %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(sink.Bytes()), &raw); err != nil {
		t.Fatalf("decode line: %v", err)
	}
	if raw["kind"] != KindAuth {
		t.Errorf("kind = %v, want %q", raw["kind"], KindAuth)
	}
	if raw["event"] != string(AuthRefresh) {
		t.Errorf("event = %v, want %q", raw["event"], AuthRefresh)
	}
	if raw["mode"] != string(ModeEngagement) {
		t.Errorf("mode = %v, want engagement", raw["mode"])
	}
	if _, ok := raw["timestamp"].(string); !ok {
		t.Errorf("timestamp is missing: %v", raw)
	}
	if _, hasTool := raw["tool"]; hasTool {
		t.Errorf("auth entry carries tool: %v", raw)
	}
	if _, hasVerdict := raw["verdict"]; hasVerdict {
		t.Errorf("auth entry carries verdict: %v", raw)
	}
	if _, hasParams := raw["params"]; hasParams {
		t.Errorf("auth entry carries params: %v", raw)
	}
	auth, ok := raw["auth"].(map[string]any)
	if !ok {
		t.Fatalf("auth = %v, want an object", raw["auth"])
	}
	if auth["server"] != "vendor" || auth["issuer"] != "https://auth.vendor.example" {
		t.Errorf("auth = %v, want server/issuer", auth)
	}
	if _, hasAction := auth["action"]; hasAction {
		t.Errorf("auth entry repeats the action inside auth: %v", auth)
	}
	if got := auth["expiry"]; got != expiry.Format(time.RFC3339) {
		t.Errorf("expiry = %v, want %s", got, expiry.Format(time.RFC3339))
	}
	scopes, _ := auth["scopes"].([]any)
	if len(scopes) != 1 || scopes[0] != "mcp:tools" {
		t.Errorf("scopes = %v, want [mcp:tools]", auth["scopes"])
	}
	if _, hasToken := auth["token"]; hasToken {
		t.Errorf("auth entry carries a token field: %v", auth)
	}
}

// TestAppendAuthFailsClosed pins the refusal contract: when the trail cannot
// be written, AppendAuth returns the failure so the caller refuses the
// authorization.
func TestAppendAuthFailsClosed(t *testing.T) {
	w := NewWriter(&failingSink{limit: 0}, WithClock(fixedClock(t)))
	if err := w.AppendAuth(AuthEntry{Action: AuthAuthorize, Server: "vendor"}, ModeSafe); err == nil {
		t.Fatal("AppendAuth() = nil with a failing sink, want an error")
	}
}
