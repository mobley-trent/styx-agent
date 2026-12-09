package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/engagementstate"
)

const reportEngagement = `apiVersion: styx.engagement/v1
name: acme-q4
operator: soc-team
expires: 2030-01-01T00:00:00Z
targets:
  - 10.0.0.33
roe:
  exploit_allowed: true
  destructive_forbidden: true
`

// writeReportStore writes a committed state document for the engagement, so a
// reader finds what a session left behind.
func writeReportStore(t *testing.T, projectDir, engagementName string) {
	t.Helper()
	store, err := engagementstate.Open(projectDir, engagementName)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()

	receipt, err := store.Update(context.Background(), engagementstate.Origin{Tool: "test"}, []engagementstate.Op{{
		Op: engagementstate.OpUpsertEntity, Kind: engagementstate.KindHost,
		Addresses: []string{"10.0.0.33"}, Hostname: "web02",
	}})
	if err != nil {
		t.Fatalf("write host: %v", err)
	}
	if len(receipt.Effects) != 1 {
		t.Fatalf("effects = %d, want 1", len(receipt.Effects))
	}
	hostID := receipt.Effects[0].ID
	if _, err := store.Update(context.Background(), engagementstate.Origin{Tool: "test"}, []engagementstate.Op{{
		Op: engagementstate.OpUpsertFinding, Title: "SMB signing disabled",
		Severity: engagementstate.SeverityHigh, Affected: []string{hostID},
	}}); err != nil {
		t.Fatalf("write finding: %v", err)
	}
}

func TestReportWritesTheDocumentAndReceipt(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "engagement.yaml"), []byte(reportEngagement), 0o600); err != nil {
		t.Fatalf("write engagement: %v", err)
	}
	writeReportStore(t, dir, "acme-q4")

	receipt, err := Report(context.Background(), ReportOptions{ProjectDir: dir})
	if err != nil {
		t.Fatalf("Report() = %v", err)
	}
	if want := "styx: report .styx/report/acme-q4.md (state revision 2, 1 findings, 0 omitted)"; receipt != want {
		t.Errorf("receipt = %q, want %q", receipt, want)
	}

	path := filepath.Join(dir, ".styx", "report", "acme-q4.md")
	data, err := os.ReadFile(path) //nolint:gosec // the path is the test's own temporary project.
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	out := string(data)
	for _, want := range []string{
		"# Engagement report — acme-q4",
		"State revision 2 · state schema 1",
		"## Engagement and authority",
		"## Findings",
		"### SMB signing disabled",
		"## Omissions and limits",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q", want)
		}
	}
}

// TestReportOutOverrideCreatesTheParent pins §5.1: --out is a file path, and a
// missing parent directory is created.
func TestReportOutOverrideCreatesTheParent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "engagement.yaml"), []byte(reportEngagement), 0o600); err != nil {
		t.Fatalf("write engagement: %v", err)
	}
	writeReportStore(t, dir, "acme-q4")

	out := filepath.Join(dir, "deliverables", "q4", "acme.md")
	receipt, err := Report(context.Background(), ReportOptions{ProjectDir: dir, Out: out})
	if err != nil {
		t.Fatalf("Report() = %v", err)
	}
	if want := "styx: report deliverables/q4/acme.md"; !strings.Contains(receipt, want) {
		t.Errorf("receipt = %q, want it to name %q", receipt, want)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("override report not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".styx", "report", "acme-q4.md")); !os.IsNotExist(err) {
		t.Errorf("default report path written despite --out: %v", err)
	}
}

// TestReportInvalidEngagementWritesNothing pins §5.3: a file that fails the
// gate's validation refuses before anything is written, at the default path or
// an override.
func TestReportInvalidEngagementWritesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	invalid := "apiVersion: styx.engagement/v1\nname: broken\ntargets:\n  - 10.0.0.33\n"
	if err := os.WriteFile(filepath.Join(dir, "engagement.yaml"), []byte(invalid), 0o600); err != nil {
		t.Fatalf("write engagement: %v", err)
	}

	out := filepath.Join(dir, "override", "acme.md")
	if _, err := Report(context.Background(), ReportOptions{ProjectDir: dir, Out: out}); err == nil {
		t.Fatal("Report() = nil, want a validation refusal")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("override report written on refusal: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".styx")); !os.IsNotExist(err) {
		t.Errorf("report directory created on refusal: %v", err)
	}
}

func TestReportCandidateResolution(t *testing.T) {
	t.Run("zero candidates refuses and names the patterns", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		_, err := Report(context.Background(), ReportOptions{ProjectDir: dir})
		if err == nil {
			t.Fatal("Report() = nil, want a refusal")
		}
		for _, want := range []string{"no engagement file", "*.engagement.yaml", "engagement.yaml"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		}
	})

	t.Run("several candidates refuse and list them", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		for _, name := range []string{"one.engagement.yaml", "two.engagement.yaml"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(reportEngagement), 0o600); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}
		_, err := Report(context.Background(), ReportOptions{ProjectDir: dir})
		if err == nil {
			t.Fatal("Report() = nil, want a refusal")
		}
		for _, want := range []string{"several engagement files", "one.engagement.yaml", "two.engagement.yaml", "--engagement"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		}
	})

	t.Run("one candidate is used", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		if err := os.WriteFile(filepath.Join(dir, "acme.engagement.yaml"), []byte(reportEngagement), 0o600); err != nil {
			t.Fatalf("write engagement: %v", err)
		}
		writeReportStore(t, dir, "acme-q4")
		if _, err := Report(context.Background(), ReportOptions{ProjectDir: dir}); err != nil {
			t.Fatalf("Report() = %v", err)
		}
	})
}

func TestReportRefusesWithoutAStore(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "engagement.yaml"), []byte(reportEngagement), 0o600); err != nil {
		t.Fatalf("write engagement: %v", err)
	}
	_, err := Report(context.Background(), ReportOptions{ProjectDir: dir})
	if err == nil {
		t.Fatal("Report() = nil, want a refusal")
	}
	for _, want := range []string{"no state store", "acme-q4", "state.json"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestReportWriteFailureLeavesThePreviousReport(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "engagement.yaml"), []byte(reportEngagement), 0o600); err != nil {
		t.Fatalf("write engagement: %v", err)
	}
	writeReportStore(t, dir, "acme-q4")

	reportDir := filepath.Join(dir, ".styx", "report")
	if err := os.MkdirAll(reportDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	path := filepath.Join(reportDir, "acme-q4.md")
	if err := os.WriteFile(path, []byte("previous report\n"), 0o600); err != nil {
		t.Fatalf("write previous: %v", err)
	}
	//nolint:gosec // a deliberately read-only directory the test owns.
	if err := os.Chmod(reportDir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() {
		//nolint:gosec // restore the test's own directory so t.TempDir can remove it.
		_ = os.Chmod(reportDir, 0o750)
	})

	if _, err := Report(context.Background(), ReportOptions{ProjectDir: dir}); err == nil {
		t.Fatal("Report() = nil, want a write failure")
	}
	data, err := os.ReadFile(path) //nolint:gosec // the path is the test's own temporary project.
	if err != nil {
		t.Fatalf("read previous: %v", err)
	}
	if string(data) != "previous report\n" {
		t.Errorf("previous report changed: %q", data)
	}
	entries, err := os.ReadDir(reportDir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("report dir holds %d entries, want only the previous report", len(entries))
	}
}
