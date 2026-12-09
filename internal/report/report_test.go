package report_test

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mobley-trent/styx-agent/internal/engagement"
	"github.com/mobley-trent/styx-agent/internal/engagementstate"
	"github.com/mobley-trent/styx-agent/internal/report"
)

// update rewrites the golden report: `go test ./internal/report -update`.
var update = flag.Bool("update", false, "rewrite the golden report")

const knownSecret = "hunter2-NEVER-RENDER-THIS"

func at(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatalf("parse %q: %v", value, err)
	}
	return parsed
}

// fixtureEngagement is a validated engagement file, parsed through the gate's
// own loader with a pinned clock.
func fixtureEngagement(t *testing.T) *engagement.Engagement {
	t.Helper()
	doc := `apiVersion: styx.engagement/v1
name: acme-q4
operator: soc-team
expires: 2027-01-01T00:00:00Z
targets:
  - 10.0.0.33
roe:
  exploit_allowed: true
  destructive_forbidden: true
  time_window:
    start: "08:00"
    end: "18:00"
    tz: UTC
  exploitation_autonomy: prompt
`
	eng, err := engagement.Parse(context.Background(), []byte(doc),
		engagement.WithClock(func() time.Time { return at(t, "2026-10-30T12:00:00Z") }))
	if err != nil {
		t.Fatalf("Parse() = %v", err)
	}
	return eng
}

// fixtureSnapshot is a small engagement holding every shape the report
// renders: a service endpoint, a host endpoint, a known secret, an unresolved
// ref, an omitted finding of each kind, and the route edges.
func fixtureSnapshot(t *testing.T) engagementstate.Snapshot {
	t.Helper()
	first := at(t, "2026-10-30T10:12:04Z")
	last := at(t, "2026-10-30T11:40:51Z")
	accessSeen := at(t, "2026-10-30T11:05:00Z")

	return engagementstate.Snapshot{
		SchemaVersion: 1,
		Revision:      41,
		Entities: []engagementstate.Entity{
			{
				ID: "host-1a2b", Kind: engagementstate.KindHost, Active: true,
				Addresses: []string{"10.0.0.33"}, Hostname: "web02",
				CreatedAt: first,
			},
			{
				ID: "service-3c4d", Kind: engagementstate.KindService, Active: true,
				Host: "host-1a2b", Port: 445, Proto: engagementstate.ProtoTCP,
				Product: "microsoft-ds", Version: "10.0", State: engagementstate.StateOpen,
			},
			{
				ID: "host-2b3c", Kind: engagementstate.KindHost, Active: true,
				Addresses: []string{"10.0.0.50"}, Hostname: "fileserver",
			},
			{
				ID: "credential-5e6f", Kind: engagementstate.KindCredential, Active: true,
				Type: engagementstate.CredentialPassword, Principal: "svc-backup",
				Secret: knownSecret,
			},
			{
				ID: "access-7a8b", Kind: engagementstate.KindAccess, Active: true,
				Principal: "svc-backup", Target: "host-2b3c", Level: engagementstate.LevelAdmin,
				Via: "finding-cccc", CreatedAt: accessSeen,
			},
		},
		Findings: []engagementstate.Finding{
			{
				ID: "finding-cccc", Active: true, Title: "SMB signing disabled",
				Severity: engagementstate.SeverityHigh, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				Status: engagementstate.StatusConfirmed, Confidence: engagementstate.ConfidenceHigh,
				Verification: engagementstate.VerificationUnverified,
				Affected:     []string{"service-3c4d"},
				Evidence: []engagementstate.Evidence{
					{Kind: engagementstate.EvidenceArtifact, Ref: ".styx/out/nmap-20261030T1012.xml"},
					{Kind: engagementstate.EvidenceNote, Ref: "signing required = false on 445/tcp"},
				},
				FirstSeen: first, LastSeen: last,
			},
			{
				ID: "finding-dddd", Active: true, Title: "Anonymous FTP read access",
				Severity: engagementstate.SeverityMedium, Status: engagementstate.StatusRiskAccepted,
				Confidence: engagementstate.ConfidenceHigh, Verification: engagementstate.VerificationVerified,
				Affected:  []string{"host-9999"},
				FirstSeen: first, LastSeen: last,
			},
			{
				ID: "finding-eeee", Active: true, Title: "Stale TLS certificate",
				Severity: engagementstate.SeverityLow, Status: engagementstate.StatusFixed,
				Confidence: engagementstate.ConfidenceMedium, Verification: engagementstate.VerificationVerified,
				Affected: []string{"host-1a2b"}, FirstSeen: first, LastSeen: last,
			},
			{
				ID: "finding-aaaa", Active: true, Title: "Refuted banner",
				Severity: engagementstate.SeverityHigh, Status: engagementstate.StatusConfirmed,
				Confidence: engagementstate.ConfidenceLow, Verification: engagementstate.VerificationRefuted,
				Affected: []string{"host-2b3c"}, FirstSeen: first, LastSeen: last,
			},
			{
				ID: "finding-bbbb", Active: false, Title: "Retired observation",
				Severity: engagementstate.SeverityInfo, Status: engagementstate.StatusDetected,
				Confidence: engagementstate.ConfidenceLow, Verification: engagementstate.VerificationUnverified,
				Affected: []string{"host-2b3c"}, FirstSeen: first, LastSeen: last,
			},
		},
		Edges: []engagementstate.Edge{
			{Type: engagementstate.EdgeExploitedVia, From: "finding-cccc", To: "access-7a8b"},
			{Type: engagementstate.EdgePivotTo, From: "access-7a8b", To: "host-2b3c"},
			{Type: engagementstate.EdgeAdminOf, From: "access-7a8b", To: "host-2b3c"},
			{Type: engagementstate.EdgeCredentialFrom, From: "credential-5e6f", To: "host-1a2b"},
			{Type: engagementstate.EdgeValidFor, From: "credential-5e6f", To: "host-2b3c"},
		},
	}
}

func render(t *testing.T) []byte {
	t.Helper()
	data, err := report.Render(fixtureSnapshot(t), fixtureEngagement(t))
	if err != nil {
		t.Fatalf("Render() = %v", err)
	}
	return data
}

// TestRenderGolden pins the whole document byte for byte.
func TestRenderGolden(t *testing.T) {
	got := render(t)
	path := filepath.Join("testdata", "acme-q4.md")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatalf("write golden: %v", err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // the golden path is this test's own fixture directory.
	if err != nil {
		t.Fatalf("read golden (run with -update): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("report differs from golden %s\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

// TestRenderIsDeterministic pins ADR-0008: two renders are byte-identical.
func TestRenderIsDeterministic(t *testing.T) {
	first := render(t)
	second := render(t)
	if !bytes.Equal(first, second) {
		t.Fatal("two renders of one snapshot differ")
	}
}

// TestSecretIsNeverRendered pins §3.4: a store holding a known secret produces
// output that does not contain it.
func TestSecretIsNeverRendered(t *testing.T) {
	if bytes.Contains(render(t), []byte(knownSecret)) {
		t.Fatal("report contains a credential secret")
	}
}

// TestDanglingRefsAreNamed pins §3.3: an unresolvable affected ref prints as
// the raw ref, marked unresolved, in the finding and in the omissions section.
func TestDanglingRefsAreNamed(t *testing.T) {
	out := string(render(t))
	if !strings.Contains(out, "host-9999 (unresolved)") {
		t.Error("finding block does not mark the unresolved ref")
	}
	if !strings.Contains(out, "unresolved affected ref: `host-9999`") {
		t.Error("omissions section does not name the unresolved ref")
	}
}

// TestOmissionCounts pins §4: the not-carried findings are counted by reason.
func TestOmissionCounts(t *testing.T) {
	out := string(render(t))
	if !strings.Contains(out, "3 finding(s) were not carried: fixed 1, refuted 1, inactive 1.") {
		t.Errorf("omission line missing or wrong:\n%s", out)
	}
	if !strings.Contains(out, "Suggested routes are advisory") {
		t.Error("no-suggestions line missing")
	}
}

// TestCredentialEnvelope pins the non-secret envelope §3.4 keeps.
func TestCredentialEnvelope(t *testing.T) {
	out := string(render(t))
	for _, want := range []string{"| password | svc-backup |", "10.0.0.33 (web02)", "10.0.0.50 (fileserver)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

// TestNilEngagementRefuses pins that a report never renders without an
// authorization half.
func TestNilEngagementRefuses(t *testing.T) {
	if _, err := report.Render(fixtureSnapshot(t), nil); err == nil {
		t.Fatal("Render() with no engagement succeeded")
	}
}
