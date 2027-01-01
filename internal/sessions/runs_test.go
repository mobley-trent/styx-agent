package sessions

import (
	"testing"
	"time"
)

func runTestEvent(kind Kind, at int, fields Event) Event {
	fields.Kind = kind
	fields.Time = time.Date(2026, 11, 14, 9, 0, at, 0, time.UTC)
	return fields
}

func TestRunIndexFoldsRunsInStartOrder(t *testing.T) {
	events := []Event{
		runTestEvent(KindUser, 0, Event{Text: "fan out"}),
		runTestEvent(KindSubagent, 1, Event{Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "fix the failing parser test"}),
		runTestEvent(KindAssistant, 2, Event{Subagent: "coder", RunID: "coder-1", Turn: 1, Text: "working"}),
		runTestEvent(KindToolCall, 3, Event{Subagent: "coder", RunID: "coder-1", Turn: 1, Tool: "read_file", Verdict: "allow"}),
		runTestEvent(KindToolCall, 4, Event{Subagent: "coder", RunID: "coder-1", Turn: 2, Tool: "bash", Verdict: "deny", Reason: "no-operator"}),
		runTestEvent(KindUsage, 5, Event{Subagent: "coder", RunID: "coder-1", PromptTokens: 100, CompletionTokens: 20, CacheHitTokens: 50, CacheMissTokens: 70, Model: "deepseek-flash"}),
		runTestEvent(KindSubagent, 6, Event{Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "fixed"}),
		runTestEvent(KindSubagent, 7, Event{Subagent: "recon", RunID: "recon-1", Detail: "start", Text: "enumerate\n10.0.0.0/24"}),
		runTestEvent(KindToolCall, 8, Event{Subagent: "recon", RunID: "recon-1", Turn: 4, Tool: "bash", Verdict: "hard-deny", Reason: "roe"}),
		runTestEvent(KindSubagent, 9, Event{Subagent: "recon", RunID: "recon-1", Detail: "error", Failure: "boom"}),
		runTestEvent(KindSubagent, 10, Event{Subagent: "critic", RunID: "critic-1", Detail: "start", Text: "judge"}),
		runTestEvent(KindToolCall, 11, Event{Subagent: "critic", RunID: "critic-1", Turn: 1, Tool: "read_file", Verdict: "allow-once"}),
		runTestEvent(KindSubagent, 12, Event{Subagent: "critic", RunID: "critic-1", Detail: "cancel", Failure: "engagement deactivated"}),
		runTestEvent(KindSubagent, 13, Event{Subagent: "coder", RunID: "coder-2", Detail: "start", Text: "no events"}),
	}

	runs := RunIndex(events)
	if len(runs) != 4 {
		t.Fatalf("RunIndex = %d runs, want 4", len(runs))
	}
	want := []struct {
		id, role, status, report, failure string
		turns, calls, refused             int
	}{
		{"coder-1", "coder", RunReported, "fixed", "", 2, 2, 1},
		{"recon-1", "recon", RunFailed, "", "boom", 4, 1, 1},
		{"critic-1", "critic", RunCancelled, "", "engagement deactivated", 1, 1, 0},
		{"coder-2", "coder", RunIncomplete, "", "", 0, 0, 0},
	}
	for i, w := range want {
		r := runs[i]
		if r.RunID != w.id || r.Role != w.role || r.Status != w.status {
			t.Errorf("run %d = {%s %s %s}, want {%s %s %s}", i, r.RunID, r.Role, r.Status, w.id, w.role, w.status)
		}
		if r.Report != w.report || r.Failure != w.failure {
			t.Errorf("run %d outcome = (%q, %q), want (%q, %q)", i, r.Report, r.Failure, w.report, w.failure)
		}
		if r.Turns != w.turns || r.ToolCalls != w.calls || len(r.Refusals) != w.refused {
			t.Errorf("run %d = {turns:%d calls:%d refusals:%d}, want {%d %d %d}",
				i, r.Turns, r.ToolCalls, len(r.Refusals), w.turns, w.calls, w.refused)
		}
	}

	coder := runs[0]
	if len(coder.Events) != 4 {
		t.Errorf("coder-1 events = %d, want its four inner events", len(coder.Events))
	}
	if coder.RanUnasked != 1 || coder.OperatorApproved != 0 || coder.Refused != 1 {
		t.Errorf("coder-1 tally = %d/%d/%d, want 1/0/1", coder.RanUnasked, coder.OperatorApproved, coder.Refused)
	}
	if !coder.Usage.Recorded || coder.Usage.PromptTokens != 100 || coder.Usage.CompletionTokens != 20 ||
		coder.Usage.CacheHitTokens != 50 || coder.Usage.CacheMissTokens != 70 {
		t.Errorf("coder-1 usage = %+v, want its own usage", coder.Usage)
	}
	if rf := coder.Refusals[0]; rf.Turn != 2 || rf.Tool != "bash" || rf.Verdict != "deny" || rf.Reason != "no-operator" {
		t.Errorf("coder-1 refusal = %+v", rf)
	}
	if runs[2].OperatorApproved != 1 {
		t.Errorf("critic-1 operator-approved = %d, want 1", runs[2].OperatorApproved)
	}
	if runs[3].Usage.Recorded || runs[3].Started.IsZero() || !runs[3].Closed.IsZero() {
		t.Errorf("coder-2 = %+v, want an open run with no usage", runs[3])
	}
}

func TestRunIndexListsDuplicateRunIDsSeparately(t *testing.T) {
	events := []Event{
		runTestEvent(KindSubagent, 1, Event{Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "first", Turn: 2}),
		runTestEvent(KindSubagent, 2, Event{Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "one"}),
		runTestEvent(KindSubagent, 3, Event{Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "second", Turn: 7}),
		runTestEvent(KindSubagent, 4, Event{Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "two"}),
	}
	runs := RunIndex(events)
	if len(runs) != 2 {
		t.Fatalf("RunIndex = %d runs, want both duplicates", len(runs))
	}
	if runs[0].Turn != 2 || runs[1].Turn != 7 || runs[0].Report != "one" || runs[1].Report != "two" {
		t.Errorf("duplicates = %+v", runs)
	}
}

func TestRunIndexIgnoresClosingWithNoStart(t *testing.T) {
	runs := RunIndex([]Event{
		runTestEvent(KindSubagent, 1, Event{Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "orphan"}),
	})
	if len(runs) != 0 {
		t.Fatalf("RunIndex = %+v, want no addressable run for an orphan close", runs)
	}
}

func TestListCountsRunsForThePicker(t *testing.T) {
	store := scripted(t)
	project := t.TempDir()
	sess, err := store.Open(project)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []Event{
		runTestEvent(KindUser, 1, Event{Text: "go"}),
		runTestEvent(KindSubagent, 2, Event{Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "one"}),
		runTestEvent(KindSubagent, 3, Event{Subagent: "coder", RunID: "coder-1", Detail: "report", Text: "done"}),
		runTestEvent(KindSubagent, 4, Event{Subagent: "recon", RunID: "recon-1", Detail: "start", Text: "two"}),
	} {
		if err := sess.Append(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	list, err := store.List(project)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].RunCount != 2 {
		t.Fatalf("List RunCount = %+v, want 2", list)
	}
}
