package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// fakeProxyCapture records what the proxy tools asked for and returns canned
// results.
type fakeProxyCapture struct {
	history     []ProxyExchange
	lastFilter  string
	lastLimit   int
	historyErr  error
	exchange    ProxyExchange
	exchangeErr error

	replayResult ProxyReplayResult
	replayErr    error
	replayReq    ProxyReplayRequest
	replayCalls  int
}

func (f *fakeProxyCapture) History(filter string, limit int) ([]ProxyExchange, error) {
	f.lastFilter = filter
	f.lastLimit = limit
	return f.history, f.historyErr
}

func (f *fakeProxyCapture) Exchange(string) (ProxyExchange, error) {
	return f.exchange, f.exchangeErr
}

func (f *fakeProxyCapture) Replay(_ context.Context, req ProxyReplayRequest) (ProxyReplayResult, error) {
	f.replayCalls++
	f.replayReq = req
	return f.replayResult, f.replayErr
}

func TestProxyToolNamesMatchTheBuiltSet(t *testing.T) {
	names := ProxyToolNames()
	if !reflect.DeepEqual(names, []string{"proxy_history", "proxy_exchange", "proxy_replay"}) {
		t.Errorf("ProxyToolNames() = %v", names)
	}
	tools := ProxyTools(&fakeProxyCapture{})
	if len(tools) != len(names) {
		t.Fatalf("ProxyTools() = %d tools, want %d", len(tools), len(names))
	}
	for i, tool := range tools {
		if tool.Name != names[i] {
			t.Errorf("tool %d = %q, want %q", i, tool.Name, names[i])
		}
		if tool.Destructive || tool.ExploitClass {
			t.Errorf("%s is tagged destructive/exploit-class; a capture read or replay is neither", tool.Name)
		}
	}
	if ProxyHistoryTool(nil).Targets != nil || ProxyExchangeTool(nil).Targets != nil {
		t.Error("capture-reading proxy tools declare scope targets; they reach no network")
	}
}

func TestProxyReplayTargetsDeriveTheURLHost(t *testing.T) {
	tool := ProxyReplayTool(nil)
	tests := []struct {
		name string
		url  string
		want []string
	}{
		{name: "ip literal", url: "http://192.0.2.44/login", want: []string{"192.0.2.44"}},
		{name: "hostname with port", url: "https://app.acme.example:8443/x", want: []string{"app.acme.example"}},
		{name: "bracketed ipv6", url: "http://[2001:db8::1]:8080/x", want: []string{"2001:db8::1"}},
		{name: "empty", url: "", want: nil},
		{name: "not a url", url: "definitely not a url", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, target := range tool.Targets(map[string]any{"url": tt.url}) {
				got = append(got, target.Addr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Targets(%q) = %v, want %v", tt.url, got, tt.want)
			}
		})
	}
}

func TestProxyHistoryNotStartedIsAnExplicitEmptyResult(t *testing.T) {
	capture := &fakeProxyCapture{historyErr: ErrProxyNotStarted}
	got, err := ProxyHistoryTool(capture).Handler(context.Background(), map[string]any{
		"filter": "", "limit": float64(0),
	})
	if err != nil {
		t.Fatalf("Handler() = %v, want an explicit empty result", err)
	}
	for _, want := range []string{"no capture exists", "has not started", "first container command"} {
		if !strings.Contains(got, want) {
			t.Errorf("Handler() = %q, want it to contain %q", got, want)
		}
	}
	if capture.lastFilter != "" || capture.lastLimit != proxyHistoryDefaultLimit {
		t.Errorf("History called with filter %q limit %d, want empty and default %d", capture.lastFilter, capture.lastLimit, proxyHistoryDefaultLimit)
	}
}

func TestProxyHistoryRendersNewestFirstAndForwardsBounds(t *testing.T) {
	capture := &fakeProxyCapture{history: []ProxyExchange{
		{ID: "ex-b", Method: "POST", URL: "https://app.acme.example/login", Status: 302, DurationMS: 8},
		{ID: "ex-a", Method: "GET", URL: "https://app.acme.example/api?token=%5Bredacted%5D", Status: 200, ReplayOf: "ex-0"},
	}}
	got, err := ProxyHistoryTool(capture).Handler(context.Background(), map[string]any{
		"filter": "GET app.acme.example /api/*", "limit": float64(2),
	})
	if err != nil {
		t.Fatalf("Handler() = %v", err)
	}
	if capture.lastFilter != "GET app.acme.example /api/*" || capture.lastLimit != 2 {
		t.Errorf("History called with filter %q limit %d, want the call's filter and limit", capture.lastFilter, capture.lastLimit)
	}
	if strings.Index(got, "ex-b") > strings.Index(got, "ex-a") {
		t.Errorf("history output = %q, want newest first", got)
	}
	for _, want := range []string{"ex-b", "POST", "302", "ex-a", "replay_of=ex-0"} {
		if !strings.Contains(got, want) {
			t.Errorf("history output = %q, want it to contain %q", got, want)
		}
	}
}

func TestProxyExchangeRendersTheRedactedViewInFull(t *testing.T) {
	capture := &fakeProxyCapture{exchange: ProxyExchange{
		ID:     "ex-1",
		Method: "GET",
		URL:    "https://app.acme.example/api?token=%5Bredacted%5D",
		Status: 200,
		RequestHeaders: []ProxyHeader{
			{Name: "Authorization", Value: "[redacted]"},
			{Name: "Accept", Value: "application/json"},
		},
		ResponseHeaders: []ProxyHeader{{Name: "Set-Cookie", Value: "[redacted]"}},
		RequestBody:     ProxyBody{Encoding: "base64", Data: "aGVsbG8=", Size: 5},
		ResponseBody:    ProxyBody{Encoding: "base64", Data: "YXV0aGVk", Size: 6},
	}}
	got, err := ProxyExchangeTool(capture).Handler(context.Background(), map[string]any{"id": "ex-1"})
	if err != nil {
		t.Fatalf("Handler() = %v", err)
	}
	for _, want := range []string{
		"id: ex-1", "https://app.acme.example/api?token=%5Bredacted%5D",
		"Authorization: [redacted]", "Set-Cookie: [redacted]", "Accept: application/json",
		"hello", "authed",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("exchange output = %q, want it to contain %q", got, want)
		}
	}
	for _, secret := range []string{"s3cret", "cookie-value"} {
		if strings.Contains(got, secret) {
			t.Errorf("exchange output = %q leaked %q", got, secret)
		}
	}
}

func TestProxyExchangeNotStartedDiffersFromUnknownID(t *testing.T) {
	notStarted := &fakeProxyCapture{exchangeErr: ErrProxyNotStarted}
	_, err := ProxyExchangeTool(notStarted).Handler(context.Background(), map[string]any{"id": "ex-1"})
	if err == nil || !strings.Contains(err.Error(), "has not started") {
		t.Errorf("Handler(not started) = %v, want the named not-started error", err)
	}

	unknown := &fakeProxyCapture{exchangeErr: errors.New(`no captured exchange: "ex-missing"`)}
	_, err = ProxyExchangeTool(unknown).Handler(context.Background(), map[string]any{"id": "ex-missing"})
	if err == nil || !strings.Contains(err.Error(), "ex-missing") || strings.Contains(err.Error(), "has not started") {
		t.Errorf("Handler(unknown id) = %v, want an unknown-id error naming the id", err)
	}
}

func TestProxyReplayRefusesEmptyOrUnparseableURL(t *testing.T) {
	capture := &fakeProxyCapture{}
	tool := ProxyReplayTool(capture)
	for _, rawURL := range []string{"", "not a url", "ftp://app.acme.example/x", "http://"} {
		_, err := tool.Handler(context.Background(), map[string]any{
			"id": "ex-1", "method": "", "url": rawURL, "headers_json": "", "body": "",
		})
		if err == nil {
			t.Errorf("Handler(url=%q) accepted it", rawURL)
		}
	}
	if capture.replayCalls != 0 {
		t.Errorf("Replay calls = %d, want none for an uncheckable URL", capture.replayCalls)
	}
}

func TestProxyReplayReturnsTheReceiptAndReplayOf(t *testing.T) {
	capture := &fakeProxyCapture{replayResult: ProxyReplayResult{
		Receipt: "capture-2.jsonl#ex-2",
		Exchange: ProxyExchange{
			ID:          "ex-2",
			Method:      "POST",
			URL:         "https://app.acme.example/api",
			Status:      200,
			ReplayOf:    "ex-1",
			RequestBody: ProxyBody{Encoding: "base64", Data: base64Of("x=1"), Size: 3},
		},
	}}
	got, err := ProxyReplayTool(capture).Handler(context.Background(), map[string]any{
		"id": "ex-1", "method": "POST", "url": "https://app.acme.example/api",
		"headers_json": `{"X-Test":"1"}`, "body": "x=1",
	})
	if err != nil {
		t.Fatalf("Handler() = %v", err)
	}
	if capture.replayReq.ID != "ex-1" || capture.replayReq.Method != "POST" ||
		capture.replayReq.URL != "https://app.acme.example/api" ||
		capture.replayReq.HeadersJSON != `{"X-Test":"1"}` || capture.replayReq.Body != "x=1" {
		t.Errorf("Replay request = %+v, want the call's overrides", capture.replayReq)
	}
	for _, want := range []string{"receipt: capture-2.jsonl#ex-2", "replay_of: ex-1", "status: 200"} {
		if !strings.Contains(got, want) {
			t.Errorf("replay output = %q, want it to contain %q", got, want)
		}
	}
}

func TestProxyReplayNotStartedAndNamedRefusals(t *testing.T) {
	notStarted := &fakeProxyCapture{replayErr: ErrProxyNotStarted}
	_, err := ProxyReplayTool(notStarted).Handler(context.Background(), map[string]any{
		"id": "ex-1", "method": "", "url": "https://app.acme.example/api", "headers_json": "", "body": "",
	})
	if err == nil || !strings.Contains(err.Error(), "has not started") {
		t.Errorf("Handler(not started) = %v, want the named not-started error", err)
	}

	unknown := &fakeProxyCapture{replayErr: errors.New(`containerlayer: no captured exchange: "ex-gone"`)}
	_, err = ProxyReplayTool(unknown).Handler(context.Background(), map[string]any{
		"id": "ex-gone", "method": "", "url": "https://app.acme.example/api", "headers_json": "", "body": "",
	})
	if err == nil || !strings.Contains(err.Error(), "ex-gone") {
		t.Errorf("Handler(unknown id) = %v, want the id named", err)
	}

	elided := &fakeProxyCapture{replayErr: errors.New(`body was elided at capture: exchange "ex-big" kept no body (4096 bytes); send one explicitly`)}
	_, err = ProxyReplayTool(elided).Handler(context.Background(), map[string]any{
		"id": "ex-big", "method": "", "url": "https://app.acme.example/api", "headers_json": "", "body": "",
	})
	if err == nil || !strings.Contains(err.Error(), "ex-big") || !strings.Contains(err.Error(), "4096") {
		t.Errorf("Handler(elided body) = %v, want the id and size named", err)
	}
}

func TestProxyToolsRefuseWithoutACapture(t *testing.T) {
	if _, err := ProxyHistoryTool(nil).Handler(context.Background(), map[string]any{"filter": "", "limit": float64(0)}); err == nil {
		t.Error("proxy_history ran without a capture")
	}
	if _, err := ProxyExchangeTool(nil).Handler(context.Background(), map[string]any{"id": "x"}); err == nil {
		t.Error("proxy_exchange ran without a capture")
	}
	if _, err := ProxyReplayTool(nil).Handler(context.Background(), map[string]any{
		"id": "x", "method": "", "url": "https://app.acme.example/", "headers_json": "", "body": "",
	}); err == nil {
		t.Error("proxy_replay ran without a capture")
	}
}

func base64Of(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}
