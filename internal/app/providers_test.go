package app

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/model/stubserver"
)

func TestProviderPoolRoutesPerProviderAndMarksOnlyDegraded(t *testing.T) {
	a := stubserver.New(
		stubserver.WithModels("a-model", "b-model"),
		stubserver.WithScript(stubserver.Turn{Text: []string{"from a"}}),
	)
	defer a.Close()
	b := stubserver.New(stubserver.WithModels("b-model"))
	bURL := b.URL()
	b.Close()

	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
providers:
  - name: a
    base_url: `+a.URL()+`
    api_key_env: ""
  - name: b
    base_url: `+bURL+`
    api_key_env: ""
models:
  - {id: a-model, provider: a, context_window: 100000, input_per_million: 1}
  - {id: b-model, provider: b, context_window: 100000}
model: a-model
routing:
  coder: b-model
`)
	opts := buildOptions(t, dir, nil)
	opts.SkipModelCheck = false
	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	ch, err := h.client.StreamTurn(context.Background(), model.ModelRequest{
		Model:    "a-model",
		Messages: []model.Message{{Role: model.RoleUser, Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("turn on provider A = %v, want success", err)
	}
	for range ch { //nolint:revive // drain
	}
	if got := h.Status(false).Provider; got != "" {
		t.Errorf("status provider after A turn = %q, want clear", got)
	}

	if _, err := h.client.StreamTurn(context.Background(), model.ModelRequest{
		Model:    "b-model",
		Messages: []model.Message{{Role: model.RoleUser, Content: "hi"}},
	}); err == nil {
		t.Fatal("turn on provider B = nil, want failure")
	} else if !strings.Contains(err.Error(), "provider b") {
		t.Errorf("provider B error = %v, want provider b named", err)
	}
	got := h.Status(false).Provider
	if got != "b provider unavailable" {
		t.Errorf("status provider = %q, want %q", got, "b provider unavailable")
	}
}

func TestBudgetRefusesEveryReachableUnpricedModel(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
models:
  - {id: root-m, context_window: 1000, input_per_million: 1}
  - {id: cheap-m, context_window: 1000}
  - {id: summary-m, context_window: 1000}
model: root-m
routing:
  coder: cheap-m
  summarizer: summary-m
`)
	opts := buildOptions(t, dir, fakemodel.New())
	opts.NonInteractive = true
	opts.Task = "work"
	opts.MaxBudget = 1
	_, err := Build(context.Background(), opts)
	if err == nil {
		t.Fatal("Build() = nil, want unpriced reachable model refusal")
	}
	for _, want := range []string{"cheap-m", "summary-m", "input_per_million", "output_per_million", "cache_hit_per_million"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal = %q, want it to name %s", err.Error(), want)
		}
	}
}

func TestUnpricedInteractiveCostReadsDashNotZero(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
models:
  - {id: local-llama, context_window: 8192}
model: local-llama
`)
	fake := fakemodel.New(fakemodel.WithTurns(fakemodel.Turn{
		Text:  []string{"hi"},
		Usage: &model.Usage{PromptTokens: 100, CompletionTokens: 10, TotalTokens: 110},
	}))
	h, err := Build(context.Background(), buildOptions(t, dir, fake))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()
	if err := h.Submit(context.Background(), "hello"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}
	if got := h.Status(false).Cost; got != "cost —" {
		t.Errorf("status cost = %q, want cost —", got)
	}
	status := h.statusText()
	if strings.Contains(status, "$0.0000") {
		t.Errorf("/status claimed a zero cost:\n%s", status)
	}
}

func TestHeadlessPrintsNoStrictModeLinePerDegradedProvider(t *testing.T) {
	stub := stubserver.New(
		stubserver.WithModels("local-model"),
		stubserver.WithScript(stubserver.Turn{Text: []string{"answer"}}),
	)
	defer stub.Close()
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
providers:
  - name: local
    base_url: `+stub.URL()+`
models:
  - {id: local-model, provider: local, context_window: 8192}
model: local-model
`)
	opts := buildOptions(t, dir, nil)
	opts.NonInteractive = true
	opts.Task = "hello"
	opts.Version = "v0.1.0"
	var out, errOut strings.Builder
	opts.Stdout, opts.Stderr = &out, &errOut
	if err := Run(context.Background(), opts); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if !strings.Contains(errOut.String(), "styx: provider local: no strict tool schemas — arguments validated by the repair layer only") {
		t.Errorf("stderr lacks the degraded capability line:\n%s", errOut.String())
	}
}

func TestStatusNamesProvidersAndRoutes(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
providers:
  - {name: deepseek, base_url: https://api.deepseek.com, api_key_env: DEEPSEEK_API_KEY, capabilities: {strict_tools: true, reasoning: true}, billing: peak_halved, strict_path: beta}
  - {name: local, base_url: http://127.0.0.1:11434/v1, api_key_env: ""}
models:
  - {id: deepseek-flash, provider: deepseek, context_window: 1000000}
  - {id: qwen-local, provider: local, wire_model: qwen3, context_window: 32768}
model: deepseek-flash
routing:
  summarizer: qwen-local
`)
	t.Setenv("DEEPSEEK_API_KEY", "secret-value")
	opts := buildOptions(t, dir, fakemodel.New())
	opts.Stdout = io.Discard
	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()
	status := h.statusText()
	for _, want := range []string{
		"deepseek-flash (deepseek)",
		"api.deepseek.com",
		"credential set",
		"credential absent",
		"strict_tools,reasoning",
		"billing flat",
		"summarizer → qwen-local (local)",
	} {
		if !strings.Contains(status, want) {
			t.Errorf("/status lacks %q:\n%s", want, status)
		}
	}
	if strings.Contains(status, "secret-value") || strings.Contains(status, "qwen3") {
		t.Errorf("/status leaked a credential or wire model:\n%s", status)
	}
}
