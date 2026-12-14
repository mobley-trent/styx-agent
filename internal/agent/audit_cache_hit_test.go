package agent

import (
	"bytes"
	"context"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/model/fakemodel"
	"github.com/mobley-trent/styx-agent/internal/policy"
)

// TestAuditRecordsTheCacheHit pins the trail's side of the saving
// (docs/web-search-and-osint.md §9): the decision for a call a cache will
// answer still goes in, marked as a hit, and an ordinary call carries no mark.
func TestAuditRecordsTheCacheHit(t *testing.T) {
	cases := []struct {
		name  string
		probe bool
		want  bool
	}{
		{name: "a cached call says so", probe: true, want: true},
		{name: "an ordinary call carries none", probe: false, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workspace(t, map[string]string{"main.go": "package main\n"})
			tool := ReadFileTool(dir)
			if tc.probe {
				tool.CacheHit = func(map[string]any) bool { return true }
			}

			var auditBuf bytes.Buffer
			engine := mustEngine(t, policy.ModeSafe,
				policy.WithProjectRules([]policy.Rule{{Tool: "read_file", Action: policy.VerdictAllow, Source: "project"}}),
			)
			fake := fakemodel.New(fakemodel.WithTurns(
				fakemodel.ToolCalls(fakemodel.Call("call-1", "read_file", `{"path":"main.go"}`)),
				fakemodel.Text("done"),
			))
			loop := NewLoop(fake, mustRegistry(t, tool), engine, audit.NewWriter(&auditBuf), testSystemPrompt)

			if _, err := loop.Run(context.Background(), nil, "read it"); err != nil {
				t.Fatalf("Run() = %v, want nil", err)
			}
			records := auditRecords(t, &auditBuf)
			if len(records) != 1 {
				t.Fatalf("audit records = %d, want 1", len(records))
			}
			if records[0].CacheHit != tc.want {
				t.Errorf("audit cache_hit = %v, want %v", records[0].CacheHit, tc.want)
			}
			// The decision itself is the same either way: a hit is a note, not
			// a permission.
			if records[0].Verdict != audit.VerdictAllow {
				t.Errorf("audit verdict = %q, want allow", records[0].Verdict)
			}
		})
	}
}
