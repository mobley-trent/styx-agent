# Engagement report — acme-q4

State revision 41 · state schema 1 · rendered from engagement state and engagement.yaml

## Engagement and authority

- target: 10.0.0.33
- operator: soc-team
- expires: 2027-01-01T00:00:00Z
- exploit_allowed: true
- destructive_forbidden: true
- time window: 08:00–18:00 UTC
- exploitation autonomy: prompt

## What this document is

This report renders the engagement's state at revision 41 together with the rules of engagement as declared in `engagement.yaml`. What the harness *did* — refusals, prompt resolutions, isolation level, interruptions — is the audit trail's subject, recorded per session as `styx-audit-<timestamp>.jsonl` in the project directory.

## Findings

| Severity | Count |
| --- | --- |
| critical | 0 |
| high | 1 |
| medium | 1 |
| low | 0 |
| info | 0 |

### SMB signing disabled

- severity: high
- cvss_vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- status: confirmed · confidence: high · verification: unverified
- affected: 10.0.0.33:445/tcp
- evidence: 2 refs
  - artifact: .styx/out/nmap-20261030T1012.xml
  - note: signing required = false on 445/tcp
- first seen: 2026-10-30T10:12:04Z
- last seen: 2026-10-30T11:40:51Z
- id: finding-cccc

### Anonymous FTP read access

- severity: medium
- status: risk_accepted · confidence: high · verification: verified
- affected: host-9999 (unresolved)
- evidence: 0 refs
- first seen: 2026-10-30T10:12:04Z
- last seen: 2026-10-30T11:40:51Z
- id: finding-dddd

## Access obtained

| Target | Level | Via | First seen |
| --- | --- | --- | --- |
| 10.0.0.50 (fileserver) | admin | finding-cccc (SMB signing disabled) | 2026-10-30T11:05:00Z |

## Credentials held

| Type | Principal | Source | Valid for |
| --- | --- | --- | --- |
| password | svc-backup | 10.0.0.33 (web02) | 10.0.0.50 (fileserver) |

## Routes taken

### access-7a8b — admin on 10.0.0.50 (fileserver)

- via finding: finding-cccc (SMB signing disabled) [EXPLOITED_VIA]
- reached: 10.0.0.50 (fileserver) [PIVOT_TO]
- first seen: 2026-10-30T11:05:00Z

## Omissions and limits

- 3 finding(s) were not carried: fixed 1, refuted 1, inactive 1.
- unresolved affected ref: `host-9999` (no active host or service with this id)
- Suggested routes are advisory and live in `exploit_plan`, not in this report.
