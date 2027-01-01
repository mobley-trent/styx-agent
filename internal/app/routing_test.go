package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
)

func TestPresetRouteUsesOwnModelAndWindow(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
compaction:
  mode: auto
  threshold: 0.85
  keep_turns: 0
models:
  - {id: root-m, context_window: 100000, input_per_million: 1}
  - {id: coder-m, context_window: 100, input_per_million: 1}
model: root-m
routing:
  coder: coder-m
permissions:
  rules:
    - tool: dispatch_subagent
      action: allow
`)
	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("d1", "dispatch_subagent", `{"role":"coder","task":"`+strings.Repeat("x", 500)+`"}`)),
		fakemodel.Text("condensed"),
		fakemodel.Text("coder report"),
		fakemodel.Text("all done"),
	))
	h, err := Build(context.Background(), buildOptions(t, dir, fake))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if got := h.routeModel("coder"); got != "coder-m" {
		t.Errorf("routeModel(coder) = %q, want coder-m", got)
	}
	if got := h.newCompactorFor("coder-m").Settings(); got.ContextWindow != 100 || got.SummarizerWindow != 100000 {
		t.Errorf("coder compactor settings = %+v, want window 100 and summarizer window 100000", got)
	}
	if got := h.compactor.Settings(); got.ContextWindow != 100000 || got.SummarizerWindow != 100000 {
		t.Errorf("root compactor settings = %+v, want root window 100000", got)
	}

	if err := h.Submit(context.Background(), "delegate"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}
	requests := fake.Requests()
	if len(requests) != 4 {
		t.Fatalf("model requests = %d, want 4 (main, summary, coder, main): %+v", len(requests), requests)
	}
	wantModels := []string{"root-m", "root-m", "coder-m", "root-m"}
	for i, want := range wantModels {
		if requests[i].Model != want {
			t.Errorf("request %d model = %q, want %q", i, requests[i].Model, want)
		}
	}
}

func TestUnsetRouteFollowsRootAfterModelSwap(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
models:
  - {id: root-a, context_window: 1000, input_per_million: 1}
  - {id: root-b, context_window: 2000, input_per_million: 1}
model: root-a
permissions:
  rules:
    - tool: dispatch_subagent
      action: allow
`)
	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("d1", "dispatch_subagent", `{"role":"coder","task":"work"}`)),
		fakemodel.Text("coder report"),
		fakemodel.Text("all done"),
	))
	h, err := Build(context.Background(), buildOptions(t, dir, fake))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if _, err := h.command("model", "root-b"); err != nil {
		t.Fatalf("/model root-b = %v", err)
	}
	if got := h.routeModel("coder"); got != "root-b" {
		t.Errorf("routeModel(coder) after /model = %q, want root-b", got)
	}
	if got := h.summarizerModel(); got != "root-b" {
		t.Errorf("summarizerModel after /model = %q, want root-b", got)
	}
	if got := h.newCompactorFor(h.routeModel("coder")).Settings(); got.ContextWindow != 2000 || got.SummarizerWindow != 2000 {
		t.Errorf("compactor settings after /model = %+v, want root-b window 2000", got)
	}
	if err := h.Submit(context.Background(), "delegate"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}
	for i, req := range fake.Requests() {
		if req.Model != "root-b" {
			t.Errorf("request %d model = %q, want root-b", i, req.Model)
		}
	}
}

func TestExplicitRouteDoesNotFollowModelSwap(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
models:
  - {id: root-a, context_window: 1000, input_per_million: 1}
  - {id: root-b, context_window: 2000, input_per_million: 1}
  - {id: coder-m, context_window: 512, input_per_million: 1}
model: root-a
routing:
  coder: coder-m
`)
	h, err := Build(context.Background(), buildOptions(t, dir, fakemodel.New()))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if _, err := h.command("model", "root-b"); err != nil {
		t.Fatalf("/model root-b = %v", err)
	}
	if got := h.routeModel("coder"); got != "coder-m" {
		t.Errorf("explicit route after /model = %q, want coder-m", got)
	}
	if got := h.newCompactorFor("coder-m").Settings(); got.ContextWindow != 512 || got.SummarizerWindow != 2000 {
		t.Errorf("coder compactor settings after /model = %+v, want run window 512 and root summarizer window 2000", got)
	}
}

func TestAuditRecordsModelForEachRequest(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\n")
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"), `
models:
  - {id: root-a, context_window: 100000, input_per_million: 1}
  - {id: coder-m, context_window: 100000, input_per_million: 1}
model: root-a
routing:
  coder: coder-m
permissions:
  rules:
    - tool: dispatch_subagent
      action: allow
`)
	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("r1", "read_file", `{"path":"main.go"}`)),
		fakemodel.ToolCalls(fakemodel.Call("d1", "dispatch_subagent", `{"role":"coder","task":"inspect"}`)),
		fakemodel.ToolCalls(fakemodel.Call("c1", "read_file", `{"path":"main.go"}`)),
		fakemodel.Text("coder done"),
		fakemodel.Text("all done"),
	))
	h, err := Build(context.Background(), buildOptions(t, dir, fake))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if err := h.Submit(context.Background(), "inspect"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}
	models := map[string]string{}
	for _, rec := range readAuditRecords(t, dir) {
		if rec.Tool == "read_file" {
			models[rec.Subagent] = rec.Model
		}
	}
	if got := models[""]; got != "root-a" {
		t.Errorf("root read_file audit model = %q, want root-a", got)
	}
	if got := models["coder"]; got != "coder-m" {
		t.Errorf("coder read_file audit model = %q, want coder-m", got)
	}
}

func TestSystemPromptIsByteStableAcrossRoutesAndModelSwap(t *testing.T) {
	configFor := func(routes string) string {
		return `
models:
  - {id: root-a, context_window: 1000, input_per_million: 1}
  - {id: root-b, context_window: 2000, input_per_million: 1}
model: root-a
` + routes
	}
	dirA := t.TempDir()
	writeFile(t, dirA, filepath.Join(".styx", "config.yaml"), configFor("routing:\n  coder: root-a\n  summarizer: root-a\n"))
	dirB := t.TempDir()
	writeFile(t, dirB, filepath.Join(".styx", "config.yaml"), configFor("routing:\n  coder: root-b\n  summarizer: root-b\n"))

	fakeA := fakemodel.New(fakemodel.WithTurns(fakemodel.Text("one"), fakemodel.Text("two")))
	hA, err := Build(context.Background(), buildOptions(t, dirA, fakeA))
	if err != nil {
		t.Fatalf("Build(A) = %v", err)
	}
	defer func() { _ = hA.Close() }()
	hB, err := Build(context.Background(), buildOptions(t, dirB, fakemodel.New()))
	if err != nil {
		t.Fatalf("Build(B) = %v", err)
	}
	defer func() { _ = hB.Close() }()

	if hA.Prompt != hB.Prompt {
		t.Fatalf("system prompt differs between two route configurations")
	}
	for _, id := range []string{"root-a", "root-b"} {
		if strings.Contains(hA.Prompt, id) {
			t.Errorf("system prompt names model %q", id)
		}
	}
	if err := hA.Submit(context.Background(), "first"); err != nil {
		t.Fatalf("Submit(first) = %v", err)
	}
	before := hA.Prompt
	if _, err := hA.command("model", "root-b"); err != nil {
		t.Fatalf("/model root-b = %v", err)
	}
	if hA.Prompt != before {
		t.Error("system prompt changed after /model swap")
	}
	if err := hA.Submit(context.Background(), "second"); err != nil {
		t.Fatalf("Submit(second) = %v", err)
	}
	requests := fakeA.Requests()
	if len(requests) != 2 {
		t.Fatalf("model requests = %d, want 2", len(requests))
	}
	if requests[0].Messages[0].Content != requests[1].Messages[0].Content {
		t.Error("request prefix differs across a /model swap")
	}
	if requests[1].Model != "root-b" {
		t.Errorf("request after /model model = %q, want root-b", requests[1].Model)
	}
}
