package config

import (
	"strings"
	"testing"
)

func TestProviderDefaultsAndCompatibility(t *testing.T) {
	cfg := Defaults()
	if len(cfg.Providers) != 1 || cfg.Providers[0].Name != "deepseek" {
		t.Fatalf("default providers = %+v, want the built-in deepseek provider", cfg.Providers)
	}
	p := cfg.Providers[0]
	if p.Billing != BillingPeakHalved || !p.Capabilities.StrictTools || !p.Capabilities.Reasoning || p.StrictPath != "beta" {
		t.Errorf("default deepseek provider = %+v, want peak_halved strict+reasoning beta", p)
	}
	info, ok := cfg.ModelInfoByID(cfg.Model)
	if !ok {
		t.Fatal("default model missing from ModelInfoByID")
	}
	if info.Provider != "deepseek" || info.Pricing.Billing != BillingPeakHalved || info.WireModel != cfg.Model {
		t.Errorf("default model info = %+v, want deepseek/peak_halved/identity wire model", info)
	}
}

func TestProvidersReplaceWholesale(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yaml", `
providers:
  - name: local
    base_url: http://127.0.0.1:11434/v1
models:
  - id: qwen-local
    provider: local
    wire_model: qwen3-coder:30b
    context_window: 262144
model: qwen-local
`)
	cfg, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	if len(cfg.Providers) != 1 || cfg.Providers[0].Name != "local" {
		t.Fatalf("providers = %+v, want only local", cfg.Providers)
	}
	if cfg.Providers[0].Billing != BillingFlat {
		t.Errorf("billing = %q, want default flat", cfg.Providers[0].Billing)
	}
	info, _ := cfg.ModelInfoByID("qwen-local")
	if info.WireModel != "qwen3-coder:30b" || info.Provider != "local" || info.Pricing.Billing != BillingFlat {
		t.Errorf("model info = %+v, want local wire model and flat billing", info)
	}
}

func TestProviderValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "duplicate provider",
			body: "providers:\n  - {name: a, base_url: https://a.example}\n  - {name: a, base_url: https://b.example}\n",
			want: "duplicate provider name",
		},
		{
			name: "missing base url",
			body: "providers:\n  - {name: a}\n",
			want: "base_url is required",
		},
		{
			name: "unknown capability",
			body: "providers:\n  - name: a\n    base_url: https://a.example\n    capabilities: {strict_tool: true}\n",
			want: "unknown capability",
		},
		{
			name: "unannotated model without deepseek",
			body: "providers:\n  - {name: local, base_url: http://127.0.0.1:1}\nmodels:\n  - {id: m, context_window: 10}\nmodel: m\n",
			want: `unknown provider "deepseek"`,
		},
		{
			name: "dangling provider",
			body: "models:\n  - {id: m, provider: nope, context_window: 10}\nmodel: m\n",
			want: `unknown provider "nope"`,
		},
		{
			name: "http public",
			body: "providers:\n  - {name: a, base_url: http://203.0.113.7/v1}\nmodels:\n  - {id: m, provider: a, context_window: 10}\nmodel: m\n",
			want: "http is accepted only",
		},
		{
			name: "http hostname",
			body: "providers:\n  - {name: a, base_url: http://localhost:11434/v1}\nmodels:\n  - {id: m, provider: a, context_window: 10}\nmodel: m\n",
			want: "http is accepted only",
		},
		{
			name: "unknown routing role",
			body: "routing:\n  bogus: deepseek-flash\n",
			want: "unknown role",
		},
		{
			name: "dangling route",
			body: "routing:\n  coder: nope\n",
			want: `model "nope"`,
		},
		{
			name: "bad billing",
			body: "providers:\n  - {name: a, base_url: https://a.example, billing: hourly}\nmodels:\n  - {id: m, provider: a, context_window: 10}\nmodel: m\n",
			want: "billing",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeConfig(t, t.TempDir(), "config.yaml", tt.body)
			_, err := Load(path, "")
			if err == nil {
				t.Fatalf("Load() = nil, want error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestProviderSchemeAllowsPrivateLiterals(t *testing.T) {
	for _, base := range []string{
		"https://api.example.com/v1",
		"http://127.0.0.1:11434/v1",
		"http://127.5.6.7:1",
		"http://[::1]:11434",
		"http://10.1.2.3:1",
		"http://172.16.0.5:1",
		"http://192.168.1.2:1",
		"http://[fc00::1]:1",
	} {
		if err := ValidateProviderBaseURL(base); err != nil {
			t.Errorf("ValidateProviderBaseURL(%q) = %v, want nil", base, err)
		}
	}
}

func TestRoutingResolvesAndReachableModels(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yaml", `
providers:
  - {name: deepseek, base_url: https://api.deepseek.com, api_key_env: DEEPSEEK_API_KEY}
  - {name: local, base_url: http://127.0.0.1:11434/v1}
models:
  - {id: deepseek-flash, provider: deepseek, context_window: 1000000, input_per_million: 0.3}
  - {id: qwen-local, provider: local, context_window: 32768}
model: deepseek-flash
routing:
  summarizer: qwen-local
  coder: qwen-local
`)
	cfg, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	if got := cfg.RouteModel("summarizer"); got != "qwen-local" {
		t.Errorf("summarizer route = %q, want qwen-local", got)
	}
	if got := cfg.RouteModel("recon"); got != "deepseek-flash" {
		t.Errorf("unset route = %q, want the root", got)
	}
	got := cfg.ReachableModels()
	if strings.Join(got, ",") != "deepseek-flash,qwen-local" {
		t.Errorf("reachable models = %v, want root plus routed", got)
	}
}
