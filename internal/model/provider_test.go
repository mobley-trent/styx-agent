package model

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/model/stubserver"
)

func newProviderClient(t *testing.T, stub *stubserver.Server, spec ProviderSpec, infos ...Info) *DeepSeekClient {
	t.Helper()
	c, err := NewDeepSeek(DeepSeekConfig{
		APIKey:       "test-key",
		BaseURL:      stub.URL(),
		Models:       infos,
		DefaultModel: infos[0].ID,
		HTTPClient:   stub.Client(),
		Provider:     &spec,
	},
		WithDeepSeekSleeper(func(context.Context, time.Duration) error { return nil }),
		WithDeepSeekBackoff(func(int) time.Duration { return 0 }),
	)
	if err != nil {
		t.Fatalf("NewDeepSeek() = %v", err)
	}
	return c
}

func TestProviderWithoutStrictToolsStripsStrictAndPath(t *testing.T) {
	stub := stubserver.New(stubserver.WithScript(stubserver.Turn{Text: []string{"ok"}}))
	defer stub.Close()
	spec := ProviderSpec{Name: "local", BaseURL: stub.URL(), StrictTools: false, Billing: BillingFlat}
	c := newProviderClient(t, stub, spec, Info{ID: "qwen-local", WireModel: "qwen3-coder:30b", ContextWindow: 1000})

	ch, err := c.StreamTurn(context.Background(), ModelRequest{
		Model:    "qwen-local",
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
		Tools:    readTools(),
	})
	if err != nil {
		t.Fatalf("StreamTurn() = %v", err)
	}
	collect(t, ch)
	req, ok := stub.LastRequest()
	if !ok {
		t.Fatal("stub saw no request")
	}
	if req.Model != "qwen3-coder:30b" {
		t.Errorf("wire model = %q, want qwen3-coder:30b", req.Model)
	}
	if req.Path != "/chat/completions" {
		t.Errorf("path = %q, want the ordinary path", req.Path)
	}
	if len(req.Tools) != 1 || req.Tools[0].Strict {
		t.Errorf("tools = %+v, want strict stripped", req.Tools)
	}
}

func TestProviderWithStrictToolsUsesStrictPath(t *testing.T) {
	stub := stubserver.New(stubserver.WithScript(stubserver.Turn{Text: []string{"ok"}}))
	defer stub.Close()
	spec := ProviderSpec{Name: "deepseek", BaseURL: stub.URL(), StrictTools: true, Reasoning: true, Billing: BillingPeakHalved, StrictPath: "beta"}
	c := newProviderClient(t, stub, spec, Info{ID: "deepseek-flash", ContextWindow: 1000})

	ch, err := c.StreamTurn(context.Background(), ModelRequest{
		Model:    "deepseek-flash",
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
		Tools:    readTools(),
	})
	if err != nil {
		t.Fatalf("StreamTurn() = %v", err)
	}
	collect(t, ch)
	req, _ := stub.LastRequest()
	if req.Path != "/beta/chat/completions" {
		t.Errorf("path = %q, want the strict path", req.Path)
	}
	if len(req.Tools) != 1 || !req.Tools[0].Strict {
		t.Errorf("tools = %+v, want strict preserved", req.Tools)
	}
}

func TestProviderWithoutReasoningEmitsNoReasoningDeltas(t *testing.T) {
	stub := stubserver.New(stubserver.WithScript(stubserver.Turn{
		Reasoning: []string{"secret reasoning"},
		Text:      []string{"answer"},
	}))
	defer stub.Close()
	spec := ProviderSpec{Name: "local", BaseURL: stub.URL(), StrictTools: false, Reasoning: false, Billing: BillingFlat}
	c := newProviderClient(t, stub, spec, Info{ID: "local-model", ContextWindow: 1000})

	ch, err := c.StreamTurn(context.Background(), ModelRequest{
		Model:    "local-model",
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("StreamTurn() = %v", err)
	}
	for _, ev := range collect(t, ch) {
		if ev.Kind == EventReasoningDelta {
			t.Errorf("unexpected reasoning delta %q", ev.Reasoning)
		}
	}
}

func TestProviderWithoutCredentialSendsNoAuthorization(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "should-not-leak")
	stub := stubserver.New(stubserver.WithScript(stubserver.Turn{Text: []string{"ok"}}))
	defer stub.Close()
	spec := ProviderSpec{Name: "local", BaseURL: stub.URL(), StrictTools: false, Billing: BillingFlat}
	c, err := NewDeepSeek(DeepSeekConfig{
		APIKey:     "",
		BaseURL:    stub.URL(),
		Models:     []Info{{ID: "local-model", ContextWindow: 1000}},
		HTTPClient: stub.Client(),
		Provider:   &spec,
	})
	if err != nil {
		t.Fatalf("NewDeepSeek() = %v", err)
	}
	ch, err := c.StreamTurn(context.Background(), ModelRequest{
		Model:    "local-model",
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("StreamTurn() = %v", err)
	}
	collect(t, ch)
	req, _ := stub.LastRequest()
	if req.Authorization != "" {
		t.Errorf("Authorization = %q, want no header", req.Authorization)
	}
}

func TestPricingFlatBillingChargesSameRateAtAnyHour(t *testing.T) {
	p := Pricing{InputPerMillion: 3, OutputPerMillion: 15, Billing: BillingFlat}
	u := Usage{PromptTokens: 1_000_000}
	peak := p.Cost(u, time.Date(2026, 9, 28, 2, 0, 0, 0, time.UTC))
	off := p.Cost(u, time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC))
	if peak != 3 || off != 3 {
		t.Errorf("flat cost peak=%v off=%v, want 3 at both", peak, off)
	}
}

func TestValidateChecksWireModelAgainstProviderList(t *testing.T) {
	stub := stubserver.New(stubserver.WithModels("qwen3-coder:30b"))
	defer stub.Close()
	spec := ProviderSpec{Name: "local", BaseURL: stub.URL(), Billing: BillingFlat}
	c := newProviderClient(t, stub, spec, Info{ID: "qwen-local", WireModel: "qwen3-coder:30b", ContextWindow: 1000})
	if err := c.Validate(context.Background()); err != nil {
		t.Errorf("Validate() = %v, want the wire model accepted", err)
	}
}

func TestNoAPIKeyProviderErrorNamesProvider(t *testing.T) {
	// Covered in app; here the client itself accepts an empty key when a
	// provider spec is supplied.
	spec := ProviderSpec{Name: "local", BaseURL: "http://127.0.0.1:1", Billing: BillingFlat}
	if _, err := NewDeepSeek(DeepSeekConfig{Models: []Info{{ID: "m"}}, Provider: &spec}); err != nil {
		t.Fatalf("NewDeepSeek(empty key) = %v, want accepted", err)
	}
	if _, err := NewDeepSeek(DeepSeekConfig{APIKey: "", Models: []Info{{ID: "m"}}}); err == nil || !strings.Contains(err.Error(), "API key") {
		t.Errorf("legacy NewDeepSeek(empty key) = %v, want API key required", err)
	}
}
