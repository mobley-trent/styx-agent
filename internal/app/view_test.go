package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/engagementstate"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

// viewClock is the pinned clock the viewer fixtures are stamped with.
var viewClock = func() time.Time {
	return time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
}

// writeViewSession writes a session through the store and returns its id and
// path, so the id-resolution path is exercised against a real store.
func writeViewSession(t *testing.T, projectDir string, events []sessions.Event) (string, string) {
	t.Helper()
	store := sessions.NewStore("", sessions.WithClock(viewClock))
	session, err := store.Open(projectDir)
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	for _, ev := range events {
		if err := session.Append(ev); err != nil {
			t.Fatalf("append event: %v", err)
		}
	}
	if err := session.Close(); err != nil {
		t.Fatalf("close session: %v", err)
	}
	return session.ID(), session.Path()
}

// viewFixtureEvents is one session covering the transcript's stream, a denied
// call, a subagent run, an engagement, and usage.
func viewFixtureEvents() []sessions.Event {
	return []sessions.Event{
		{Kind: sessions.KindUser, Text: "scan the host"},
		{Kind: sessions.KindAssistant, Reasoning: "Look at the ports.", Text: "Port 80 is open."},
		{Kind: sessions.KindToolCall, Tool: "bash", Params: map[string]any{"command": "nmap -p80 10.0.0.33"}, Verdict: "allow", Reason: "rule-match"},
		{Kind: sessions.KindToolResult, Tool: "bash", Result: "80/tcp open http\n"},
		{Kind: sessions.KindToolCall, Tool: "bash", Params: map[string]any{"command": "curl 10.9.9.9"}, Verdict: "deny", Reason: "out-of-scope"},
		{Kind: sessions.KindSubagent, Subagent: "recon", RunID: "r1", Detail: "start", Text: "Fingerprint the host"},
		{Kind: sessions.KindToolResult, Subagent: "recon", RunID: "r1", Tool: "bash", Result: "OpenSSH_8.9p1"},
		{Kind: sessions.KindSubagent, Subagent: "recon", RunID: "r1", Text: "Recon complete"},
		{Kind: sessions.KindEngagement, Engagement: "acme-q4"},
		{Kind: sessions.KindUsage, PromptTokens: 120, CompletionTokens: 24, Model: "deepseek-flash"},
	}
}

// TestViewRendersAFixtureSession covers §6.2: a header, the transcript through
// the shared renderer, the labelled findings block, and the session's totals,
// all as plain text.
func TestViewRendersAFixtureSession(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	writeReportStore(t, dir, "acme-q4")

	id, _ := writeViewSession(t, dir, viewFixtureEvents())
	out, err := View(ViewOptions{ProjectDir: dir, Argument: id})
	if err != nil {
		t.Fatalf("View() = %v", err)
	}

	for _, want := range []string{
		"session " + id,
		"project " + sessions.ProjectKey(dir),
		"first event 2026-10-01T12:00:00Z",
		"10 events",
		"> scan the host",
		"Look at the ports.",
		"Port 80 is open.",
		"nmap -p80 10.0.0.33",
		"80/tcp open http",
		"subagent recon · run r1",
		"OpenSSH_8.9p1",
		"Recon complete",
		"## Findings — engagement state at view time, revision 2",
		"SMB signing disabled",
		"usage 144 tokens (120 prompt, 24 completion; cache 0 hit / 0 miss)",
		"cost $",
		"denied 1 call",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("view output is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("view output carries an ANSI sequence:\n%q", out)
	}
}

// TestViewFlushesAnUnclosedSubagentBlock covers a session that ended mid-run:
// the block is still in the writer's live region, and the viewer prints its
// persisted events instead of dropping them.
func TestViewFlushesAnUnclosedSubagentBlock(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	id, _ := writeViewSession(t, dir, []sessions.Event{
		{Kind: sessions.KindUser, Text: "fingerprint the host"},
		{Kind: sessions.KindSubagent, Subagent: "recon", RunID: "r1", Detail: "start", Text: "Fingerprint the host"},
		{Kind: sessions.KindToolResult, Subagent: "recon", RunID: "r1", Tool: "bash", Result: "OpenSSH_8.9p1"},
	})

	out, err := View(ViewOptions{ProjectDir: dir, Argument: id})
	if err != nil {
		t.Fatalf("View() = %v", err)
	}
	for _, want := range []string{
		"subagent recon · run r1 · incomplete",
		"OpenSSH_8.9p1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("view output is missing %q:\n%s", want, out)
		}
	}
	// The preview repeats the run's last line; the body itself prints once.
	if got := strings.Count(out, "\n    OpenSSH_8.9p1"); got != 1 {
		t.Errorf("unclosed run body printed %d times, want once:\n%s", got, out)
	}
}

// TestViewMalformedLineContinues covers §6.3: a damaged record is named and the
// rest of the file still prints.
func TestViewMalformedLineContinues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "broken.jsonl")
	first, err := json.Marshal(sessions.Event{Time: viewClock(), Kind: sessions.KindUser, Text: "before the damage"})
	if err != nil {
		t.Fatal(err)
	}
	last, err := json.Marshal(sessions.Event{Time: viewClock(), Kind: sessions.KindAssistant, Text: "after the damage"})
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Join([]string{string(first), "{not json", string(last)}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write session: %v", err)
	}

	out, err := View(ViewOptions{ProjectDir: dir, Argument: path})
	if err != nil {
		t.Fatalf("View() = %v", err)
	}
	for _, want := range []string{
		"! unreadable record at line 2:",
		"> before the damage",
		"after the damage",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("view output is missing %q:\n%s", want, out)
		}
	}
}

// TestViewUnknownKindIsSkipped covers §6.3: an unknown kind prints nothing.
func TestViewUnknownKindIsSkipped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "future.jsonl")
	body := `{"time":"2026-10-01T12:00:00Z","kind":"future_tool","text":"mystery payload"}` + "\n" +
		`{"time":"2026-10-01T12:00:01Z","kind":"user","text":"known text"}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write session: %v", err)
	}

	out, err := View(ViewOptions{ProjectDir: dir, Argument: path})
	if err != nil {
		t.Fatalf("View() = %v", err)
	}
	if strings.Contains(out, "mystery payload") || strings.Contains(out, "future_tool") {
		t.Errorf("unknown kind was rendered:\n%s", out)
	}
	if !strings.Contains(out, "known text") {
		t.Errorf("known event after an unknown kind was lost:\n%s", out)
	}
}

// TestViewUnknownIDListsSessions covers §6.1: an unknown id exits with the ids
// that do exist.
func TestViewUnknownIDListsSessions(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	known, _ := writeViewSession(t, dir, []sessions.Event{{Kind: sessions.KindUser, Text: "hello"}})

	_, err := View(ViewOptions{ProjectDir: dir, Argument: "not-a-session"})
	if err == nil {
		t.Fatal("View(unknown id) = nil, want an error")
	}
	for _, want := range []string{"not-a-session", "known sessions:", known} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

// TestViewRendersNoCredentialSecret covers §3.4 and §6.4: a store holding a
// credential's secret never puts that value in the viewer's output.
func TestViewRendersNoCredentialSecret(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	writeReportStore(t, dir, "acme-q4")

	const secret = "hunter2-do-not-print"
	store, err := engagementstate.Open(dir, "acme-q4")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := store.Update(context.Background(), engagementstate.Origin{Tool: "test"}, []engagementstate.Op{{
		Op: engagementstate.OpUpsertEntity, Kind: engagementstate.KindCredential,
		Type: "password", Principal: "svc-backup", Secret: secret,
	}}); err != nil {
		t.Fatalf("write credential: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	id, _ := writeViewSession(t, dir, viewFixtureEvents())
	out, err := View(ViewOptions{ProjectDir: dir, Argument: id})
	if err != nil {
		t.Fatalf("View() = %v", err)
	}
	if strings.Contains(out, secret) {
		t.Errorf("view output carries the credential secret:\n%s", out)
	}
}

// TestViewPathArgument covers §6.1: a .jsonl path opens that file directly.
func TestViewPathArgument(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "direct.jsonl")
	ev, err := json.Marshal(sessions.Event{Time: viewClock(), Kind: sessions.KindUser, Text: "from the path"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(ev, '\n'), 0o600); err != nil {
		t.Fatalf("write session: %v", err)
	}

	out, err := View(ViewOptions{ProjectDir: t.TempDir(), Argument: path})
	if err != nil {
		t.Fatalf("View() = %v", err)
	}
	if !strings.Contains(out, "session direct") || !strings.Contains(out, "> from the path") {
		t.Errorf("path view output = %q, want the file's id and transcript", out)
	}
}

// TestViewEmptyFileFails covers §6.3: a missing or empty file is an error that
// names the path.
func TestViewEmptyFileFails(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	if _, err := View(ViewOptions{ProjectDir: dir, Argument: empty}); err == nil {
		t.Fatal("View(empty) = nil, want an error naming the path")
	} else if !strings.Contains(err.Error(), empty) {
		t.Errorf("error %q does not name %q", err, empty)
	}

	missing := filepath.Join(dir, "missing.jsonl")
	if _, err := View(ViewOptions{ProjectDir: dir, Argument: missing}); err == nil {
		t.Fatal("View(missing) = nil, want an error naming the path")
	} else if !strings.Contains(err.Error(), missing) {
		t.Errorf("error %q does not name %q", err, missing)
	}
}
