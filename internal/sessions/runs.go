package sessions

import (
	"time"

	"github.com/mobley-trent/styx-agent/internal/audit"
)

// Child-run statuses (docs/child-runs.md §5.2). A run is addressable as
// (session, run id) over its parent's persisted events; these names describe
// how its closing bracket ended it.
const (
	// RunReported is a run closed by a report: the outcome text is the report.
	RunReported = "reported"
	// RunFailed is a run closed by an error: the outcome text is the error.
	RunFailed = "failed"
	// RunCancelled is a run a gate transition closed: the outcome text is the
	// transition's reason.
	RunCancelled = "cancelled"
	// RunIncomplete is a run with no closing event before the file ends.
	RunIncomplete = "incomplete"
)

// RunRefusal is one tool call a child run refused, folded from its own
// tool_call events (docs/child-runs.md §5.3).
type RunRefusal struct {
	// Turn is the run's own turn counter at the refusal.
	Turn int
	// Tool is the invoked tool.
	Tool string
	// Verdict is the audit verdict: deny or hard-deny.
	Verdict string
	// Reason is the engine's reason, when one was recorded.
	Reason string
}

// RunUsage is a run's token totals, folded from the usage events carrying its
// run id (docs/child-runs.md §5.4).
type RunUsage struct {
	PromptTokens     int
	CompletionTokens int
	CacheHitTokens   int
	CacheMissTokens  int
	// Recorded reports whether the run produced any usage event, so a run
	// with none says so rather than printing zero.
	Recorded bool
}

// Run is one child run derived from its parent session's persisted events
// (docs/child-runs.md §2, §5). It is a pure fold: no state beyond the events.
type Run struct {
	// RunID is the run's address within the session.
	RunID string
	// Role is the subagent role that ran it.
	Role string
	// Status is reported, failed, cancelled, or incomplete.
	Status string
	// Brief is the dispatch task from the start event.
	Brief string
	// Started is the start event's time.
	Started time.Time
	// Closed is the closing event's time, zero while the run is incomplete.
	Closed time.Time
	// Turn is the start event's turn position, used when reporting an
	// ambiguous run id.
	Turn int
	// Turns is the run's own highest loop turn counter.
	Turns int
	// ToolCalls counts the run's tool_call events, refused ones included.
	ToolCalls int
	// Events is the run's inner events in file order, excluding its brackets.
	Events []Event
	// Report is the closing report text, verbatim.
	Report string
	// Failure is a failed run's error or a cancelled run's reason.
	Failure string
	// Refusals is every refused tool call in file order.
	Refusals []RunRefusal
	// RanUnasked counts allow/allow-plan calls, OperatorApproved counts
	// allow-once/allow-session calls, and Refused counts deny/hard-deny calls.
	RanUnasked       int
	OperatorApproved int
	Refused          int
	// Model is the model ID the run used, folded from its own events
	// (docs/providers-and-routing.md §7). Empty when no event named one.
	Model string
	// Usage is the run's token totals.
	Usage RunUsage
}

// runKey mirrors the renderer's run identity: the run id, falling back to the
// role when a producer set no id.
func runKey(ev Event) string {
	if ev.RunID != "" {
		return ev.RunID
	}
	return ev.Subagent
}

// RunIndex derives the child runs in start order from a session's persisted
// events (docs/child-runs.md §4–§5). A closing event with no start is not
// addressable and never appears. An inner event folds into the most recent
// open run with the same key.
func RunIndex(events []Event) []Run {
	var runs []Run
	open := map[string][]int{}
	for _, ev := range events {
		key := runKey(ev)
		if ev.Kind == KindSubagent {
			if ev.Detail == "start" && key != "" {
				runs = append(runs, Run{
					RunID:   key,
					Role:    ev.Subagent,
					Status:  RunIncomplete,
					Brief:   ev.Text,
					Started: ev.Time,
					Turn:    ev.Turn,
				})
				open[key] = append(open[key], len(runs)-1)
				continue
			}
			if idx, ok := popOpen(open, key); ok {
				r := &runs[idx]
				r.Closed = ev.Time
				r.Status, r.Report, r.Failure = closeRun(ev)
			}
			continue
		}
		if ev.Subagent == "" && ev.RunID == "" {
			continue
		}
		idx, ok := latestOpen(open, key)
		if !ok {
			// A usage event carrying the run id still belongs to the run even
			// if a hand-edited log placed it after the close; other inner
			// events only fold into an open run.
			if ev.Kind == KindUsage && ev.RunID != "" {
				if idx = lastRunByID(runs, ev.RunID); idx < 0 {
					continue
				}
				runs[idx].foldUsage(ev)
			}
			continue
		}
		r := &runs[idx]
		r.Events = append(r.Events, ev)
		if ev.Model != "" {
			r.Model = ev.Model
		}
		if ev.Turn > r.Turns {
			r.Turns = ev.Turn
		}
		switch ev.Kind {
		case KindToolCall:
			r.ToolCalls++
			r.tally(ev)
		case KindUsage:
			r.foldUsage(ev)
		}
	}
	return runs
}

// CountRuns counts the child runs a session holds: one per start event, the
// same set RunIndex lists. It is a single fold over events already in memory,
// so the /resume picker needs no second replay (docs/child-runs.md §4).
func CountRuns(events []Event) int {
	n := 0
	for _, ev := range events {
		if ev.Kind == KindSubagent && ev.Detail == "start" && runKey(ev) != "" {
			n++
		}
	}
	return n
}

// closeRun maps a closing bracket event to a status and its outcome text.
func closeRun(ev Event) (status, report, failure string) {
	switch {
	case ev.Detail == "cancel":
		return RunCancelled, "", ev.Failure
	case ev.Failure != "":
		return RunFailed, "", ev.Failure
	default:
		return RunReported, ev.Text, ""
	}
}

// tally folds one tool_call event into the run's verdict counts and refusals.
func (r *Run) tally(ev Event) {
	switch audit.Verdict(ev.Verdict) {
	case audit.VerdictAllow, audit.VerdictAllowPlan:
		r.RanUnasked++
	case audit.VerdictAllowOnce, audit.VerdictAllowSession:
		r.OperatorApproved++
	case audit.VerdictDeny, audit.VerdictHardDeny:
		r.Refused++
		r.Refusals = append(r.Refusals, RunRefusal{
			Turn:    ev.Turn,
			Tool:    ev.Tool,
			Verdict: ev.Verdict,
			Reason:  ev.Reason,
		})
	}
}

// foldUsage adds one usage event to the run's token totals.
func (r *Run) foldUsage(ev Event) {
	r.Usage.Recorded = true
	r.Usage.PromptTokens += ev.PromptTokens
	r.Usage.CompletionTokens += ev.CompletionTokens
	r.Usage.CacheHitTokens += ev.CacheHitTokens
	r.Usage.CacheMissTokens += ev.CacheMissTokens
}

// popOpen removes and returns the most recent open run for a key.
func popOpen(open map[string][]int, key string) (int, bool) {
	list := open[key]
	if len(list) == 0 {
		return 0, false
	}
	idx := list[len(list)-1]
	list = list[:len(list)-1]
	if len(list) == 0 {
		delete(open, key)
	} else {
		open[key] = list
	}
	return idx, true
}

// latestOpen returns the most recent open run for a key without consuming it.
func latestOpen(open map[string][]int, key string) (int, bool) {
	list := open[key]
	if len(list) == 0 {
		return 0, false
	}
	return list[len(list)-1], true
}

// lastRunByID returns the index of the most recent run with a run id, or -1.
func lastRunByID(runs []Run, id string) int {
	for i := len(runs) - 1; i >= 0; i-- {
		if runs[i].RunID == id {
			return i
		}
	}
	return -1
}
