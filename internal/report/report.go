// Package report renders an engagement report: one Markdown document over
// engagement state plus the engagement file's rules of engagement
// (docs/reports-and-viewer.md §3).
//
// Boundary rule: this package is a pure projection. It does no I/O, reads no
// clock, and touches no store, so two renders of one snapshot are
// byte-identical (ADR-0008, ADR-0015). It adds no fact of its own: no
// remediation prose, no score, and never a credential secret.
package report

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mobley-trent/styx-agent/internal/engagement"
	"github.com/mobley-trent/styx-agent/internal/engagementstate"
	"github.com/mobley-trent/styx-agent/internal/findingsexport"
	"github.com/mobley-trent/styx-agent/internal/policy"
)

// Render projects one snapshot and one validated engagement file into the
// report document (§3.1). The document order is fixed; nothing iterates a map.
func Render(snap engagementstate.Snapshot, eng *engagement.Engagement) ([]byte, error) {
	if eng == nil {
		return nil, errors.New("report: an engagement file is required")
	}
	var b strings.Builder

	writeHeader(&b, snap, eng)
	writeAuthority(&b, eng)
	writeBoundary(&b, snap)
	writeFindings(&b, snap)
	writeAccess(&b, snap)
	writeCredentials(&b, snap)
	writeRoutes(&b, snap)
	writeOmissions(&b, snap)

	return []byte(b.String()), nil
}

// writeHeader writes the title and the state identity (§3.6).
func writeHeader(b *strings.Builder, snap engagementstate.Snapshot, eng *engagement.Engagement) {
	fmt.Fprintf(b, "# Engagement report — %s\n\n", eng.Name())
	fmt.Fprintf(b, "State revision %d · state schema %d · rendered from engagement state and engagement.yaml\n\n",
		snap.Revision, snap.SchemaVersion)
}

// writeAuthority writes the authorization half, each line as declared (§3.1).
func writeAuthority(b *strings.Builder, eng *engagement.Engagement) {
	b.WriteString("## Engagement and authority\n\n")
	targets := eng.Targets()
	if len(targets) == 0 {
		b.WriteString("- target: (none declared)\n")
	}
	for _, target := range targets {
		fmt.Fprintf(b, "- target: %s\n", target)
	}
	operator := eng.Operator()
	if operator == "" {
		operator = "(not declared)"
	}
	fmt.Fprintf(b, "- operator: %s\n", operator)
	if expires, ok := eng.Expires(); ok {
		fmt.Fprintf(b, "- expires: %s\n", formatTime(expires))
	} else {
		b.WriteString("- expires: evergreen\n")
	}

	roe := eng.ROE()
	fmt.Fprintf(b, "- exploit_allowed: %t\n", roe.ExploitAllowed)
	fmt.Fprintf(b, "- destructive_forbidden: %t\n", roe.DestructiveForbidden)
	fmt.Fprintf(b, "- time window: %s\n", describeWindow(roe.TimeWindow))
	fmt.Fprintf(b, "- exploitation autonomy: %s\n\n", roe.AutonomyLevel())
}

// describeWindow renders the declared time window as declared.
func describeWindow(w *policy.TimeWindow) string {
	if w == nil {
		return "none"
	}
	tz := w.TZ
	if tz == "" {
		tz = "UTC"
	}
	return fmt.Sprintf("%s–%s %s", w.Start, w.End, tz)
}

// writeBoundary writes the paragraph that tells a reader what this document
// cannot say (§3.2).
func writeBoundary(b *strings.Builder, snap engagementstate.Snapshot) {
	b.WriteString("## What this document is\n\n")
	fmt.Fprintf(b, "This report renders the engagement's state at revision %d together with the rules of "+
		"engagement as declared in `engagement.yaml`. What the harness *did* — refusals, prompt "+
		"resolutions, isolation level, interruptions — is the audit trail's subject, recorded per "+
		"session as `styx-audit-<timestamp>.jsonl` in the project directory.\n\n", snap.Revision)
}

// writeFindings writes the severity table and one block per reportable finding
// in the export's §4 order (§3.3).
func writeFindings(b *strings.Builder, snap engagementstate.Snapshot) {
	b.WriteString("## Findings\n\n")

	resolved := findingsexport.ReportableResolved(snap)
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, s := range []engagementstate.Severity{
		engagementstate.SeverityCritical, engagementstate.SeverityHigh,
		engagementstate.SeverityMedium, engagementstate.SeverityLow,
		engagementstate.SeverityInfo,
	} {
		count := 0
		for _, r := range resolved {
			if r.Finding.Severity == s {
				count++
			}
		}
		fmt.Fprintf(b, "| %s | %d |\n", s, count)
	}
	b.WriteString("\n")
	if len(resolved) == 0 {
		b.WriteString("No reportable findings.\n\n")
		return
	}
	for _, r := range resolved {
		writeFinding(b, r)
	}
}

// writeFinding writes one finding's block.
func writeFinding(b *strings.Builder, r findingsexport.ResolvedFinding) {
	f := r.Finding
	fmt.Fprintf(b, "### %s\n\n", f.Title)
	fmt.Fprintf(b, "- severity: %s\n", f.Severity)
	if f.CVSSVector != "" {
		fmt.Fprintf(b, "- cvss_vector: %s\n", f.CVSSVector)
	}
	fmt.Fprintf(b, "- status: %s · confidence: %s · verification: %s\n", f.Status, f.Confidence, f.Verification)
	if len(r.Affected) == 0 {
		b.WriteString("- affected: none\n")
	} else {
		fmt.Fprintf(b, "- affected: %s\n", strings.Join(r.Affected, ", "))
	}
	fmt.Fprintf(b, "- evidence: %d refs\n", len(f.Evidence))
	for _, e := range f.Evidence {
		fmt.Fprintf(b, "  - %s: %s\n", e.Kind, e.Ref)
	}
	fmt.Fprintf(b, "- first seen: %s\n", formatTime(f.FirstSeen))
	fmt.Fprintf(b, "- last seen: %s\n", formatTime(f.LastSeen))
	fmt.Fprintf(b, "- id: %s\n\n", f.ID)
}

// writeAccess writes one row per foothold (§3.1).
func writeAccess(b *strings.Builder, snap engagementstate.Snapshot) {
	b.WriteString("## Access obtained\n\n")
	accesses := activeEntities(snap, engagementstate.KindAccess)
	if len(accesses) == 0 {
		b.WriteString("None recorded.\n\n")
		return
	}
	b.WriteString("| Target | Level | Via | First seen |\n| --- | --- | --- | --- |\n")
	for _, a := range accesses {
		via := a.Via
		if via == "" {
			via = "—"
		} else if title := findingTitle(snap, via); title != "" {
			via = via + " (" + title + ")"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n",
			describeRef(snap, a.Target), orDash(a.Level), via, formatTime(a.CreatedAt))
	}
	b.WriteString("\n")
}

// writeCredentials writes one row per credential, never its secret (§3.4).
func writeCredentials(b *strings.Builder, snap engagementstate.Snapshot) {
	b.WriteString("## Credentials held\n\n")
	credentials := activeEntities(snap, engagementstate.KindCredential)
	if len(credentials) == 0 {
		b.WriteString("None recorded.\n\n")
		return
	}
	b.WriteString("| Type | Principal | Source | Valid for |\n| --- | --- | --- | --- |\n")
	for _, c := range credentials {
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n",
			orDash(c.Type), orDash(c.Principal), describeRef(snap, credentialSource(snap, c.ID)),
			describeTargets(snap, validFor(snap, c.ID)))
	}
	b.WriteString("\n")
}

// writeRoutes writes the exploitation chain per foothold, derived from edges
// (§3.5). Suggested routes are not derived here.
func writeRoutes(b *strings.Builder, snap engagementstate.Snapshot) {
	b.WriteString("## Routes taken\n\n")
	accesses := activeEntities(snap, engagementstate.KindAccess)
	if len(accesses) == 0 {
		b.WriteString("None recorded.\n\n")
		return
	}
	for _, a := range accesses {
		fmt.Fprintf(b, "### %s — %s on %s\n\n", a.ID, orDash(a.Level), describeRef(snap, a.Target))
		finding := exploitFinding(snap, a.ID)
		if finding == "" {
			finding = a.Via
		}
		if finding == "" {
			b.WriteString("- via finding: none recorded\n")
		} else if title := findingTitle(snap, finding); title != "" {
			fmt.Fprintf(b, "- via finding: %s (%s) [EXPLOITED_VIA]\n", finding, title)
		} else {
			fmt.Fprintf(b, "- via finding: %s [EXPLOITED_VIA]\n", finding)
		}
		reached := pivotTargets(snap, a.ID)
		if len(reached) == 0 {
			b.WriteString("- reached: none recorded\n")
		} else {
			fmt.Fprintf(b, "- reached: %s [PIVOT_TO]\n", describeTargets(snap, reached))
		}
		fmt.Fprintf(b, "- first seen: %s\n\n", formatTime(a.CreatedAt))
	}
}

// writeOmissions writes what the document did not carry (§4).
func writeOmissions(b *strings.Builder, snap engagementstate.Snapshot) {
	b.WriteString("## Omissions and limits\n\n")

	_, omitted := findingsexport.Counts(snap)
	if omitted == 0 {
		b.WriteString("- No findings were omitted.\n")
	} else {
		fmt.Fprintf(b, "- %d finding(s) were not carried: %s.\n", omitted, omissionBreakdown(snap))
	}

	unresolved := unresolvedRefs(snap)
	if len(unresolved) == 0 {
		b.WriteString("- No unresolved affected refs.\n")
	} else {
		for _, ref := range unresolved {
			fmt.Fprintf(b, "- unresolved affected ref: `%s` (no active host or service with this id)\n", ref)
		}
	}

	b.WriteString("- Suggested routes are advisory and live in `exploit_plan`, not in this report.\n")
}

// omissionBreakdown counts the not-carried findings by reason, in fixed order.
func omissionBreakdown(snap engagementstate.Snapshot) string {
	counts := []struct {
		label string
		n     int
	}{
		{"false_positive", 0},
		{"fixed", 0},
		{"refuted", 0},
		{"inactive", 0},
	}
	for _, f := range snap.Findings {
		if findingsexport.Reportable(f) {
			continue
		}
		switch {
		case !f.Active:
			counts[3].n++
		case f.Verification == engagementstate.VerificationRefuted:
			counts[2].n++
		case f.Status == engagementstate.StatusFalsePositive:
			counts[0].n++
		case f.Status == engagementstate.StatusFixed:
			counts[1].n++
		}
	}
	parts := make([]string, 0, len(counts))
	for _, c := range counts {
		if c.n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", c.label, c.n))
		}
	}
	if len(parts) == 0 {
		return "unclassified"
	}
	return strings.Join(parts, ", ")
}

// unresolvedRefs lists the reportable findings' unresolvable affected refs,
// unique and sorted.
func unresolvedRefs(snap engagementstate.Snapshot) []string {
	seen := map[string]bool{}
	var refs []string
	for _, r := range findingsexport.ReportableResolved(snap) {
		for _, ref := range r.Unresolved {
			if seen[ref] {
				continue
			}
			seen[ref] = true
			refs = append(refs, ref)
		}
	}
	sort.Strings(refs)
	return refs
}

// activeEntities returns the snapshot's active entities of one kind, sorted by
// id.
func activeEntities(snap engagementstate.Snapshot, kind engagementstate.Kind) []engagementstate.Entity {
	var out []engagementstate.Entity
	for _, e := range snap.Entities {
		if e.Kind == kind && e.Active {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// exploitFinding is the finding an EXPLOITED_VIA edge names as the access's
// producer, in edge order.
func exploitFinding(snap engagementstate.Snapshot, accessID string) string {
	for _, e := range snap.Edges {
		if e.Type == engagementstate.EdgeExploitedVia && e.To == accessID {
			return e.From
		}
	}
	return ""
}

// pivotTargets lists the hosts an access reaches through PIVOT_TO, sorted.
func pivotTargets(snap engagementstate.Snapshot, accessID string) []string {
	var targets []string
	for _, e := range snap.Edges {
		if e.Type == engagementstate.EdgePivotTo && e.From == accessID {
			targets = append(targets, e.To)
		}
	}
	sort.Strings(targets)
	return targets
}

// credentialSource is the entity a CREDENTIAL_FROM edge names as the secret's
// origin, or empty when none was recorded.
func credentialSource(snap engagementstate.Snapshot, credentialID string) string {
	for _, e := range snap.Edges {
		if e.Type == engagementstate.EdgeCredentialFrom && e.From == credentialID {
			return e.To
		}
	}
	return ""
}

// validFor lists the targets a VALID_FOR edge names, sorted.
func validFor(snap engagementstate.Snapshot, credentialID string) []string {
	var targets []string
	for _, e := range snap.Edges {
		if e.Type == engagementstate.EdgeValidFor && e.From == credentialID {
			targets = append(targets, e.To)
		}
	}
	sort.Strings(targets)
	return targets
}

// describeRef resolves an entity id to a coordinate: address and hostname for
// a host, address:port/proto for a service. A missing or inactive ref prints
// as the raw id.
func describeRef(snap engagementstate.Snapshot, id string) string {
	if id == "" {
		return "—"
	}
	e, ok := snap.Entity(id)
	if !ok || !e.Active {
		return id
	}
	switch e.Kind {
	case engagementstate.KindHost:
		return hostCoordinate(e)
	case engagementstate.KindService:
		host, ok := snap.Entity(e.Host)
		if !ok || !host.Active || host.Kind != engagementstate.KindHost {
			return id
		}
		return fmt.Sprintf("%s:%d/%s", hostCoordinate(host), e.Port, e.Proto)
	}
	return id
}

// hostCoordinate renders a host's primary address and hostname.
func hostCoordinate(e engagementstate.Entity) string {
	if e.Hostname == "" || len(e.Addresses) == 0 {
		if e.Hostname != "" {
			return e.Hostname
		}
		if len(e.Addresses) > 0 {
			return e.Addresses[0]
		}
		return e.ID
	}
	return fmt.Sprintf("%s (%s)", e.Addresses[0], e.Hostname)
}

// describeTargets joins resolved refs, or "—" when empty.
func describeTargets(snap engagementstate.Snapshot, ids []string) string {
	if len(ids) == 0 {
		return "—"
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, describeRef(snap, id))
	}
	return strings.Join(out, "; ")
}

// findingTitle is a finding's title, or empty when the store lacks it.
func findingTitle(snap engagementstate.Snapshot, id string) string {
	f, ok := snap.Finding(id)
	if !ok {
		return ""
	}
	return f.Title
}

// orDash renders an empty value as an em dash.
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// formatTime renders a store timestamp as RFC 3339 UTC, or "—" when zero. It
// comes from the record, so it is deterministic.
func formatTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339)
}
