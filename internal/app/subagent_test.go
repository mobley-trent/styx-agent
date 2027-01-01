package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

func TestDispatchSubagentEndToEnd(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"permissions:\n  rules:\n    - tool: dispatch_subagent\n      action: allow\n")

	fake := fakemodel.New(fakemodel.WithTurns(
		// Main loop: dispatch the coder role.
		fakemodel.ToolCalls(fakemodel.Call("d1", "dispatch_subagent", `{"role":"coder","task":"fix the build"}`)),
		// Coder run: an isolated context that just reports.
		fakemodel.Text("the coder report"),
		// Main loop: finish.
		fakemodel.Text("all done"),
	))

	h, err := Build(context.Background(), buildOptions(t, dir, fake))
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()

	if _, ok := h.Tools.Lookup("dispatch_subagent"); !ok {
		t.Fatal("the session registry has no dispatch_subagent tool")
	}

	if err := h.Submit(context.Background(), "delegate the fix"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}

	// The dispatch tool result is the subagent's report.
	var dispatchResult string
	for _, m := range h.Messages() {
		if m.Role == model.RoleTool && m.ToolCallID == "d1" {
			dispatchResult = m.Content
		}
	}
	if dispatchResult != "the coder report" {
		t.Errorf("dispatch tool result = %q, want the subagent report", dispatchResult)
	}

	// The coder run streamed its own system prompt and reduced tool set.
	requests := fake.Requests()
	if len(requests) < 2 {
		t.Fatalf("model requests = %d, want the main call and the subagent call", len(requests))
	}
	subReq := requests[1]
	if !strings.Contains(subReq.Messages[0].Content, "Role: coder") {
		t.Errorf("subagent system prompt = %q, want the coder role", subReq.Messages[0].Content)
	}
	for _, tool := range subReq.Tools {
		if tool.Name == "dispatch_subagent" {
			t.Error("the coder run received dispatch_subagent; nesting must be impossible")
		}
	}

	// The run is persisted in the session JSONL with attribution.
	events, err := h.sessions.Replay(dir, h.SessionID())
	if err != nil {
		t.Fatalf("Replay() = %v, want nil", err)
	}
	var starts, reports int
	for _, ev := range events {
		if ev.Kind != sessions.KindSubagent || ev.Subagent != "coder" {
			continue
		}
		switch ev.Detail {
		case "start":
			starts++
		case "report":
			reports++
			if ev.Text != "the coder report" {
				t.Errorf("persisted report = %q, want the subagent report", ev.Text)
			}
		}
	}
	if starts != 1 || reports != 1 {
		t.Errorf("persisted subagent events = %d start / %d report, want one each", starts, reports)
	}
}

// subagentStartIDs replays a session and returns every subagent start run id
// in file order.
func subagentStartIDs(t *testing.T, h *Harness, id string) []string {
	t.Helper()
	events, err := h.sessions.Replay(h.WorkDir, id)
	if err != nil {
		t.Fatalf("Replay() = %v", err)
	}
	var ids []string
	for _, ev := range events {
		if ev.Kind == sessions.KindSubagent && ev.Detail == "start" {
			ids = append(ids, ev.RunID)
		}
	}
	return ids
}

// TestResumeSeedsSubagentRunIDs pins §2.3 end to end: a fresh session's first
// dispatch is coder-1, and each resume continues above every persisted coder
// run, so two resumes in a row keep ascending.
func TestResumeSeedsSubagentRunIDs(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"permissions:\n  rules:\n    - tool: dispatch_subagent\n      action: allow\n")
	opts := buildOptions(t, dir, fakemodel.New())

	dispatchCoder := func(resumeID string) (string, []string) {
		fake := fakemodel.New(fakemodel.WithTurns(
			fakemodel.ToolCalls(fakemodel.Call("d1", "dispatch_subagent", `{"role":"coder","task":"work"}`)),
			fakemodel.Text("the coder report"),
			fakemodel.Text("done"),
		))
		opts.Client = fake
		h, err := Build(context.Background(), opts)
		if err != nil {
			t.Fatalf("Build() = %v", err)
		}
		defer func() { _ = h.Close() }()
		if resumeID != "" {
			if _, err := h.Resume(resumeID); err != nil {
				t.Fatalf("Resume(%s) = %v", resumeID, err)
			}
		}
		if err := h.Submit(context.Background(), "delegate"); err != nil {
			t.Fatalf("Submit() = %v", err)
		}
		id := h.SessionID()
		return id, subagentStartIDs(t, h, id)
	}

	id, ids := dispatchCoder("")
	if len(ids) != 1 || ids[0] != "coder-1" {
		t.Fatalf("fresh session run ids = %v, want [coder-1]", ids)
	}

	_, ids = dispatchCoder(id)
	if len(ids) != 2 || ids[1] != "coder-2" {
		t.Fatalf("first resume run ids = %v, want the new run coder-2", ids)
	}

	_, ids = dispatchCoder(id)
	if len(ids) != 3 || ids[2] != "coder-3" {
		t.Fatalf("second resume run ids = %v, want the new run coder-3", ids)
	}
}

// TestResumeLeavesDuplicateRunIDsUntouched pins §2.3's forensic rule: a
// fixture that already holds two coder-1 starts is not rewritten. The next
// dispatch still mints above it, and both original records stay in place.
func TestResumeLeavesDuplicateRunIDsUntouched(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".styx", "config.yaml"),
		"permissions:\n  rules:\n    - tool: dispatch_subagent\n      action: allow\n")
	opts := buildOptions(t, dir, fakemodel.New())

	store := sessions.NewStore("")
	sess, err := store.Open(dir)
	if err != nil {
		t.Fatalf("Open() = %v", err)
	}
	id := sess.ID()
	for _, detail := range []string{"start", "report", "start", "report"} {
		if err := sess.Append(sessions.Event{
			Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: detail,
			Text: "work",
		}); err != nil {
			t.Fatalf("Append() = %v", err)
		}
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}

	fake := fakemodel.New(fakemodel.WithTurns(
		fakemodel.ToolCalls(fakemodel.Call("d1", "dispatch_subagent", `{"role":"coder","task":"work"}`)),
		fakemodel.Text("the coder report"),
		fakemodel.Text("done"),
	))
	opts.Client = fake
	h, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	defer func() { _ = h.Close() }()
	if _, err := h.Resume(id); err != nil {
		t.Fatalf("Resume() = %v", err)
	}
	if err := h.Submit(context.Background(), "delegate"); err != nil {
		t.Fatalf("Submit() = %v", err)
	}

	ids := subagentStartIDs(t, h, id)
	want := []string{"coder-1", "coder-1", "coder-2"}
	if len(ids) != len(want) {
		t.Fatalf("run ids = %v, want both duplicate starts kept plus coder-2", ids)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Errorf("run id %d = %q, want %q", i, ids[i], want[i])
		}
	}
}
