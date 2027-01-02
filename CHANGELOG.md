# Changelog

All notable changes to styx are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Releases are cut from stable tags only; there are no nightly or beta channels.
How a release is made — and how the GitHub Release notes are taken from this
file — is documented in [RELEASING.md](RELEASING.md).

## [Unreleased]

## [v0.4.0] - 2027-01-02

### Added

- The interception capture is exposed to the model through three strict tools: `proxy_history`
  lists recent exchanges newest first with a `METHOD host path` glob filter and a bounded limit,
  `proxy_exchange` reads one exchange in full, and `proxy_replay` re-sends a captured exchange
  through the running proxy with optional method, `url`, `headers_json`, and body overrides.
  `proxy_history` and `proxy_exchange` render the capture's existing redacted view and never
  return a credential value, while the segment on disk keeps the real bytes so replay-as-captured
  still authenticates; a replay's receipt cites `capture-<n>.jsonl#<id>` and records `replay_of`.
  Safe mode denies the two capture reads and prompts for replay; engagement mode allows the reads,
  allows an in-scope replay, prompts an out-of-scope one, and never treats replay as exploit-class.
  No proxy tool starts the session: before the proxy starts, `proxy_history` returns an explicit
  empty result and `proxy_exchange` / `proxy_replay` return a named not-started error. `proxy_*`
  joins the `exploit-dev` preset beside `webapp`. (#184)
- Proxy audit records are now non-verdict entries: lifecycle, CA creation and installation, and
  scope denials record `kind: "proxy"`, an `event`, mode, and isolation (including
  `degraded-isolation` for degraded sessions), with decision content only and no `verdict`,
  `tool`, or `params`. A start whose audit write fails leaves no listener; a denial whose audit
  write fails still returns `403` and names the failure. MCP authorization records share the same
  shape: `kind: "auth"` with a top-level `event` for authorize, refresh, or revoke. (#182)
- Provider breadth and per-agent model routing. A `providers:` block declares each
  OpenAI-compatible endpoint with its `base_url`, `api_key_env` variable name (empty means no
  credential), closed `capabilities` set (`strict_tools`, `reasoning`), `billing` clock
  (`peak_halved` or `flat`, default `flat`), and optional `strict_path`. Models name a `provider`
  (default `deepseek`) and an optional `wire_model` (default `id`); `id` stays the unique identity,
  routing key, and pricing key. A `routing:` map names the model for `summarizer` and each built-in
  preset; an absent route follows the root model. Config validation refuses duplicate or missing
  providers, dangling providers or routes, unknown roles or capability keys, and `http` endpoints
  with a non-private host, including via `STYX_BASE_URL`. Each provider has its own lazily resolved
  client and status marker; a provider below `strict_tools` receives descriptors without `strict`
  and no strict path, and announces itself once with a `styx: provider <name>: no strict tool
  schemas` line and in `/status`. Routing is never a fallback: a down provider fails that agent's
  first turn, and a per-run compactor uses the run's own window with the summarizer input clipped
  at `min(run, summarizer)`. A budgeted run refuses every unpriced reachable model together, an
  unpriced interactive cost reads `cost —`, audit records gain an additive `model` field, and
  child-run views print the run's model from its own events. (#178)
- `styx view` can index and show child runs from the parent session log. `styx view <session>
  --runs` prints one row per child run in start order with run id, role, status, turns, refused
  count, and the brief's first line; a session with no runs prints `no child runs` and exits `0`.
  `styx view <session> --run <id>` prints one child run through the same renderer as the session
  transcript, with its header, brief, outcome, refusals, token and cost totals, and labelled
  findings; a run id that is unknown or matches more than one run is an error that names the
  session and the matches. Child runs are derived from the parent session events only, so the log
  format does not change. The parent view prints each run whole at its closing event, stacks blocks
  when a run id repeats, and marks a closing event with no start as `(start missing)`. The
  `/resume` picker detail line now carries the session's run count (`· 0 runs`, `· 1 run`, `· 3
  runs`). (#176)
- Subagent run ids are now seeded from the session log at `/resume`, so one session never reuses a
  run id. The replay `/resume` already performs folds each role's persisted `KindSubagent` start
  events and takes the highest `<n>`, and the dispatcher's per-role sequence continues above it
  (`coder-1`, then `coder-2`). Ids stay `<role>-<n>`: nothing new is persisted and no format changes.
  A fresh session still starts at 1. A log that already holds a duplicate id is not repaired; the
  next dispatch still mints above it. (#175)
- Remote MCP OAuth servers now authorize through an operator-only authorization-code flow with PKCE
  and a loopback callback. `styx mcp auth <server>` and the `/mcp` panel show a distinct server
  authorization card with the endpoint, issuer, scopes, callback, expiry, and the URL to open or
  paste back; revoking asks for confirmation first. Grants are stored per project and server under
  `~/.local/share/styx/mcp/<project>/<server>/` in mode `0600`, refresh is serialized across
  sessions, and token values never appear in the UI, lifecycle detail, audit trail, or tool
  results. Authorize, refresh, and revoke write auth audit records; a failed authorize or refresh
  audit refuses the action, and a failed revoke audit still deletes the local grant and reports the
  failure. `styx mcp auth` lists every server's transport, status, auth state, issuer, scopes,
  expiry, and token path. (#173)
- Remote MCP servers: an `mcp.servers` entry can now reach a server over streamable HTTP instead of
  launching a subprocess, with the transport inferred from the keys it declares (`command` means
  `stdio`, `url` means `http`). New keys, each with a default: `url`, `auth` (`oauth` by default,
  also `bearer` and `none`), `token_env` (the name of the variable holding a bearer token, never the
  token), `client_id` for a preregistered OAuth client, `timeout` (30s), `connect_timeout` (10s),
  `max_response_bytes` (1 MiB), and `max_retries` (3). Validation refuses a key that would otherwise
  be silently ignored: `command` with `url`, an `http` entry with `args` or `env`, `token_env`
  without `auth: bearer`, `client_id` without `auth: oauth`, `sse`, a non-loopback `http://` URL,
  and a non-positive limit. Existing entries parse unchanged. A remote server that answers HTTP 401
  or 403 reports the new `auth_required` state with the command that authorizes it, and the session
  keeps running; a `token_env` that names an unset variable reports `auth_failed` and names the
  variable. Neither adds an exit code, and nothing reconnects in the background: the next call is
  the retry. `max_response_bytes` bounds one response body and one SSE event. A body over the cap
  cannot be decoded, so the tool result names the tool, the key, the limit it hit, and the fix,
  instead of a bare decode error; the long-lived notification stream is not cut (it spans the
  session), and its per-event bound is what keeps a broken server from buffering one event without
  limit. A tool-list change now re-discovers that server and the lifecycle event names what was
  added or removed; a server-initiated request (sampling, roots, elicitation) is refused with a
  protocol error and one lifecycle note. (#172)
- `web_search` is the harness's own search tool: query text out, third-party titles, URLs, and
  snippets back, and never a page fetch. It carries no scope targets at all — a query has no
  destination — and reaches Exa over plain HTTP from a compiled-in endpoint, reading `EXA_API_KEY`
  from the environment and nowhere else. One attempt, no retries, 15s timeout, a byte cap on the
  body, and redirects refused; a missing key fails the first search rather than the session. The
  result envelope is plain text with a fixed untrusted header, `max_results` clamped to 1–20
  (default 8), 300-character snippet caps, control characters stripped, and an explicit
  `0 results` line. `roe.osint_allowed` is a new optional engagement-file flag (absent = forbidden)
  that gates the call class `policy.Call.PublicReach`: absent or false hard-denies a search before
  the rule table, so no project overlay can widen it; present, the call allows and audits in
  engagement mode and prompts in safe mode, and it counts as network so `time_window` binds it.
  `recon` and `webapp` gain the tool. A query it has already asked in this session is answered
  from a session cache, so a repeat sends nothing and costs nothing; the result envelope and the
  audit entry say when that happened. (#171)
- Fan-out is taught in prompt text and stays legible when several runs are live. The
  `dispatch_subagent` description says independent tasks may be dispatched together in one turn;
  the red team workflow names the shapes — one `recon` run per segment at enumeration, `webapp`
  and `identity` together when both surfaces are in play, `critic` after an exploitation round —
  and the blue team workflow names `critic` over its findings list. The status bar counts live
  runs (`runs 3/4`, or `runs 4/4 (1 queued)` while a dispatch waits on the cap). The live region
  clamps to the terminal's height: blocks render in start order until the height is spent, then
  one `… N more runs (identity, critic)` line names the rest, and a finished run's block frees
  its rows when it prints to scrollback. A cancelled run prints as cancelled with its reason.
  (#168)
- Subagent runs are bounded at four concurrent runs (`subagent.DefaultMaxConcurrentRuns`),
  overridable through the `Runner` config with no new YAML key. A dispatch past the cap waits,
  first in first out, so a wider fan-out completes in waves; a queued dispatch honours its turn's
  cancellation and never starts a run nobody awaits. The cap bounds runs, not calls, and holds
  with or without the budget cap. A gate transition — `/mode safe`, or `/engagement` onto a
  different file — cancels every live and queued run: the run closes with a `cancel` session
  event naming the transition, its pending dispatch returns that error, and no state write
  follows. The audit keeps the calls the run made up to that point. Delegation's verdict is now
  mode-dependent (`prompt` in safe mode, `allow` and audited in engagement mode), so a
  non-interactive engagement run can fan out while a non-interactive safe-mode run still cannot.
  (#167)
- Four specialist subagent presets join the registry — `webapp` (HTTP-only web application testing),
  `identity` (AD enumeration and the path into the domain), `post-exploit` (privesc, movement, and
  documentation), and `critic` (a read-only, advisory judge of the record) — and every run dispatched
  inside an engagement is stamped with a frozen engagement frame: mode, engagement name, and the ROE
  posture rendered by the same function the main prompt's §7.4 summary reads. The frame names no
  target, no credential, and no audit entry. The gate follows what a role presumes: `webapp`,
  `identity`, and `critic` need only an active engagement, while `post-exploit` and `exploit-dev`
  also need `exploit_allowed`. `critic` receives the read-only state bundle (`state_query`,
  `attack_path_suggest`, `exploit_plan_suggest`), so it cannot write the record even by
  mis-declaration, and the network class is derived from the allowlist over the `browser_*`,
  `proxy_*`, and `web_search` reach tools. `webapp` names tools that are not registered yet, so it
  cannot dispatch until #171 adds `web_search` and #184 adds `proxy_history`, `proxy_exchange`, and
  `proxy_replay`: `dispatch_subagent` refuses it with `tool "web_search" is not in this session's
  tool set`, and after #171 it would name `proxy_history`. Its other tools are registered. (#166)
- `styx view <session-id | path.jsonl>` prints one session offline as plain text on stdout — no
  server, pager process, interactivity, or filters; the terminal is the pager and `grep` is the
  filter. A `.jsonl` path opens that file, anything else resolves through the session store for the
  current project, and an unknown id exits `1` naming the ids that exist. Output is the transcript
  through the shared renderer (reasoning and full tool output included, under the safety cap), a
  header with the session id, project, first event time, and event count, a findings block labelled
  as the engagement's state at view time and filtered by the export's reportable predicate, and a
  footer with the session's own token and cost totals and its denial count. A damaged line prints
  `! unreadable record at line N: <reason>` and reading continues; an unknown event kind is skipped
  silently and unknown keys are tolerated. Subagent runs print inline with role and run attribution;
  no credential value is ever rendered. Exit `0`/`1`/`2`. (#165)
- `styx report` renders one engagement as a Markdown document from engagement state plus the
  engagement file's rules of engagement, and nothing else — never the audit trail. The document has
  a fixed section order: authority as declared, the boundary paragraph naming the audit trail for
  everything state cannot claim, the reportable findings in the export's own predicate and sort
  order, access obtained, credentials held as their non-secret envelope, routes taken derived from
  `EXPLOITED_VIA` / `PIVOT_TO` / `ADMIN_OF` / `VALID_FOR` edges, and the omissions the document did
  not carry. A credential secret is never rendered. No wall clock: the header states the state's
  revision, so two renders of one snapshot are byte-identical. The command resolves the one
  discovered engagement file (refusing on zero or several, with `--engagement` as the override),
  reflects the gate's own `engagement.Load` validation, reads the store without taking its write
  lock, and writes `.styx/report/<engagement>.md` (or `--out`) atomically, replacing the previous
  report. Exit `0`/`1`/`2`, one receipt on stderr, nothing on stdout. (#164)
- `--scope-mode diff` / `--diff-base <ref>` narrow a non-interactive run to the targets a change
  actually declares, intersected with the engagement's pool — a diff can only ever remove targets,
  never add one. A changed file is a declaration only when its extension is `.json`/`.yaml`/`.yml`
  *and* its content carries a format key; candidates are read through the same loader
  `api_spec_load` uses, harness-side and with no state write, so a CI run that exits without a turn
  records nothing. A changed declaration that will not load refuses the run (`1`) naming the file and
  the parse error, because a scope flag must not claim a narrowing the run cannot keep; a changed
  file that declares nothing contributes nothing. The diff's changed operations on the narrowed
  hosts reach the model as engagement context (`changed: POST /users/{id}`) that authorizes nothing,
  since host level is the only granularity the gate, the container edge, and the audit enforce
  identically. A change that maps to no authorized target exits `0` with one line, the normal
  summary, and nothing scanned; the identity line carries the mode and the base commit, the audit
  records the effective pool, and `--scope-mode diff` needs `--engagement`, an explicit base, and
  `-n`. (#160)
- `api_spec_load` turns an OpenAPI 3.0/3.1, Swagger 2.0, or Postman v2.1 document into a declared
  surface a run can see. One tool sniffs the format from the document itself, resolves every declared
  server once at load, and checks the resolved addresses against the engagement's targets: an in-scope
  server becomes a `host` entity tagged `declared` (upserted on its address, so a reload reuses its
  id), while an out-of-scope, unresolvable, or non-HTTP server is refused by name with the pool it
  missed — a refused sibling never blocks the in-scope ones, and a refused nested server takes only
  the operations under it. Nothing widens scope and nothing prompts: the fix for a refusal is a
  reviewed line in `engagement.yaml`. A load writes no service, finding, credential, edge, or evidence
  — a declaration is not an observation — and it neither raises nor clears a pending-parse
  obligation. The bounded receipt carries counts, auth requirements (scheme name, type, location;
  never a value), and a literal-credential count, while the full operation inventory lands under
  `.styx/out/api/<stem>-<hash>.json` as a derived, gitignored artifact rewritten per load. Safe mode
  denies the tool; engagement mode allows it, audited — the load writes its own target-set row naming
  the document, the usable and refused counts, and every resolved address — and all four subagent
  presets receive it. A declared name is pinned for the session only after the host batch commits, so
  a failed load pins nothing. (#159)
- The red-team workflow names the browser in its recon phase: drive an exposed web surface through
  `browser_read` snapshots and their handles, with page loads, redirect hops, and subresources
  scope-checked and cookie and storage values never exposed. (#158)
- The harness browser drives a pinned Chromium as a host subprocess behind the session proxy.
  The six `browser_*` tools (navigate, read, click, type, screenshot, download) launch the browser
  lazily on first use with `--proxy-server` at the harness proxy and QUIC and WebRTC's non-proxied
  UDP disabled, so no second egress path exists, and with the engagement CA's SPKI pinned on the
  command line so exactly one process trusts it. The binary is a declared prerequisite: an absent
  or wrong-major build is a named error, never a silent downgrade. CDP binds a random loopback
  port reported only in the profile's `DevToolsActivePort`, and the harness reaches it through a
  per-launch token gate on its own loopback listener. `browser_read` returns a bounded aria
  snapshot (8192 by default, capped at 32768) whose interactive nodes carry per-snapshot numbers;
  click, type, and download accept only those numbers, and an unknown or stale handle is a named
  error telling the model to take a fresh snapshot. Screenshots and downloads are artifacts under
  `.styx/out/browser/<session>/` and `.styx/out/downloads/<session>/` — paths, sizes, and metadata,
  never bytes — with a server-supplied download name reduced to a safe basename. No tool reads or
  returns a cookie, `Set-Cookie`, `Authorization`, or storage value. The profile lives at
  `~/.local/share/styx/browsers/<project>/<engagement>/` behind a pid-checked lockfile that refuses
  a second writer by naming the locking session; safe mode gets an ephemeral profile deleted at
  session end. A crash is a named transport error, the next call relaunches with the profile's
  cookies intact, and teardown closes the browser gracefully before releasing the profile. (#157)
- `--max-budget <usd>` caps a non-interactive run's model spend. The ceiling is measured from the
  run's own usage accounting and the configured per-model rates, never estimated before a call, so
  the crossing turn completes and its tool calls run while the next model call is refused. Spend is
  priced by `internal/model` unchanged and compared by a new pure `internal/budget`; the loop's
  between-turns seam checks it for every loop, subagents included. Half and 80% announce themselves
  once each to the model as a tail-appended note and to the operator as a `styx: ` line, one new
  `sessions.KindBudget` event carries the measurement, and the summary's usage line names the cap.
  A spent cap is a broken run (exit `1`) — the gate is never consulted and the `--out` export is
  still written — a model with none of the three rates set refuses to start, and a completed turn
  with no provider usage ends the run rather than leave the ceiling unenforced. (#153)
- The egress proxy gains an engagement-mode interception shape beside the safe-mode tunnel.
  CONNECT is terminated with one CA per engagement at
  `~/.local/share/styx/pki/<project>/<engagement>/`, key at `0600`, created on first use and
  reused; every request re-resolves against the pinned IP set and is refused with a structured
  `403` naming the reason, an `out-of-scope` audit decision, and a capture line — never a prompt.
  Safe mode keeps a plain tunnel with no capture. Exchanges land in
  `.styx/out/captures/<session>/capture-<n>.jsonl`, rotating at 8 MiB and naming the new segment
  in the receipt, bodies over 256 KiB elided to size and SHA-256, a `gap` written on restart, and
  the record written before any byte is relayed, so a full disk refuses the exchange rather than
  letting it pass uncaptured. The capture holds the real bytes; only the model-facing reads
  redact `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, and any `token`, `key`,
  `secret`, `password`, or `session` name, which keeps an authenticated replay authenticating
  while its credential stays out of context. Lifecycle, CA creation, and scope denials are audit
  decisions; proxies are never a second, quiet way around scope. The container's CA trust and
  egress forcing, the browser, and the nine reach tools follow in their own changes. (#155)
- The session container trusts the engagement's interception proxy and reaches it or nothing. The
  CA is bound read-only at `/usr/local/share/ca-certificates/styx-engagement.crt` and installed
  with `update-ca-certificates`; an install the harness cannot confirm — the bundle update failing,
  or the CA's hashed link missing afterwards — refuses the session, naming the mount and the
  install step, rather than running with TLS that fails or silently skips verification. Every
  session now starts its egress proxy, safe-mode tunnel included, and carries `HTTP_PROXY`,
  `HTTPS_PROXY`, and their lower-case spellings in the container; while capture is on the session
  firewall permits nothing but the proxy's own listener, so a tool that ignores the environment is
  denied at the edge instead of passing uncaptured, and where the firewall cannot be programmed
  the internal network already leaves the proxy as the only path. The capture opens with the
  session, `/mode safe` and session end stop the listener and flush the segment, and lifecycle, CA
  creation and installation, and scope denials are audit decisions. (#156)

### Changed

- The TUI's committed transcript is now rendered by the new `internal/transcript` package, which
  the coming local run viewer reuses, so a replayed session prints exactly what the TUI printed live.
  Styling is injected: the TUI passes its theme, a pipe passes a plain style with no ANSI. No output
  change for the shipped TUI, which a golden test pins. (#163)

### Fixed

- A slash command that emits session events no longer freezes the TUI. The program's message
  channel is unbuffered and a command such as `/mode safe` runs inside the program's own update
  loop, so the events it emits — including the `cancel` event that closes each live subagent run —
  waited on the loop that was blocking on them, and the screen stopped after the mode switch.
  Session events and permission prompts now reach the program through a pump goroutine, in order,
  so a send made while the loop runs a command never waits on it. A permission prompt that arrived
  during a slash command used to stall the turn the same way. (#167)

## [v0.3.0] - 2026-11-12

### Changed

- Attack paths rank only the footholds an engagement actually holds. An exploit already in the
  record is provenance on the foothold it produced, so `attack_path_suggest` no longer prices an
  exploit step — nor the verification multiplier that step carried — and its worked example now
  prices a route the record can actually produce. An unreachable target instead names the unrun
  findings sitting on nodes you can already reach: a hint, never a recommendation. (#95)
- The TUI builds against Bubble Tea v2.1.0. Earlier v2 releases left the rows a
  shrinking live region gave up as stale text on screen, which the new command
  menu and pickers would show on every keystroke; v2.1.0 clears them.

### Added

- Exploitation has an approval dial and a ranked plan. `roe.exploitation_autonomy: prompt | auto`
  is an optional engagement key, defaulted to the restrictive `prompt`: at `auto` an in-scope,
  non-destructive exploit-class call is approved without asking, while `exploit_allowed: false`,
  out-of-scope targets, destructive-tagged calls, and the time window all still bind first and the
  level never reads engagement state. The new `exploit_plan_suggest` tool ranks the eligible
  findings by positioning + exploit cost, cheapest first, naming the ones no route reaches yet —
  advisory text only, never scheduled or pre-authorized. The level is visible in the prompt's ROE
  summary, the status bar (`exploit auto`), the headless identity line, and every exploit-class
  audit entry. `Rank` sits beside `Compute` in `internal/attackpath` and re-prices nothing: a row's
  prices are exactly what `attack_path_suggest` returns for that finding. (#142)
- Exec runs in the verified sandbox image. The harness pins `ghcr.io/mobley-trent/styx-sandbox` by
  digest and checks its keyless signature — the certificate chains to a Fulcio root embedded in the
  binary, its SCT and Rekor timestamp verify, and the signing identity is the sandbox workflow on
  `main` — **before** the image is pulled, so unverified bytes never reach the daemon. A verified
  bundle is cached per digest and re-verified offline, which is the air-gap path. Failure refuses the
  session at start and names the digest, the expected identity, and the reason; there is no fallback
  image. The image's toolset declaration is read once after start: the pinned image's is compiled
  into the prompt, an operator image's arrives as turn content, and a manifest that disagrees with
  the binary refuses. `container.image` may pin another digest only under the new
  `--allow-unverified-image` flag, which prompts once, records the waiver in the audit trail, and
  writes no trust cache; `styx --version` prints the pinned digest. Adds
  `github.com/sigstore/sigstore-go`. (#130)
- The sandbox image is built and published from pinned inputs: the Kali base digest, an exact apt
  version for every package, a hash-locked semgrep install, and checksummed tool data (nuclei
  templates, semgrep rules, a SecLists subset, the trivy databases). The image declares itself in
  `/etc/styx/toolset.json` and `/etc/styx/build-info.json`, a workflow builds it for `amd64` and
  `arm64` and signs the index digest keyless, and `scripts/sandbox-bump.sh` pins a published digest
  in the binary as a reviewed change. (#129)
- `--fail-on <severity>` turns a finished `-n` run's findings into a build verdict: a gated finding
  (active, not `false_positive` or `fixed`, not `refuted`, and not `risk_accepted`) at or above the
  threshold exits `3`, a run that denied a prompt with no operator exits `4`, and a broken run stays
  `1` — the exit code is a verdict, never a crash report. The gate reads the same snapshot and the
  same predicate the `--out` export renders, evaluated after the write and before teardown, so the
  artifact and the verdict cannot disagree. Severity is the threshold and verification never moves
  it, though the one stderr line reports how many failing findings are unverified. Given without
  `-n`, or with anything but critical, high, medium, low, or info, it is a usage error. (#124)
- `--out <dir>` on a non-interactive run writes the findings export: `vulnerabilities.json`, a
  `vulnerabilities.csv` in DefectDojo's import columns, and a SARIF 2.1.0 `findings.sarif`, all
  rendered from engagement state and nothing else, so identical state produces byte-identical files
  and a CI diff means the security posture changed. Affected hosts and services are resolved to
  their addresses, ports, and products, an endpoint that no longer resolves is carried as
  `unknown` rather than dropped, and the envelope counts what was omitted. All three files are
  written together through temp-and-rename before the exit status exists; a failed write removes
  the set and fails the run. Given without `-n` it is a usage error. (#122)
- `-n` / `--non-interactive <task>`: one task, one turn, no terminal, no command surface, and stdin
  never read. A prompted action is denied with the audit reason `no-operator` — the turn continues,
  and the run reports itself not clean — rather than manufactured into an allow; a diff applies only
  when a committed rule or an engagement scope already allowed the call; and a plan is never
  pre-approved. stdout carries the answer alone, stderr the transcript and the four-line end
  summary, and the first SIGINT/SIGTERM cancels the turn with the teardown a normal end gets. An
  engagement state store held by another live session refuses the run at startup instead of scanning
  and recording nothing. (#120)
- `attack_path_suggest` takes a finding as a target and prices exploitation as a **terminal** step
  of the route: base 3 × the finding's confidence × its verification (×1 verified, ×3 unverified)
  × a static ×4 OPSEC noise, reported beside the positioning price and the total, with severity
  carried as a label and never charged. Nothing follows the exploit, because the record says
  nothing about what an unrun exploit yields — the arrival level stays the positioning route's,
  the yield is unknown, and the model records the real foothold afterwards. A finding affected on
  several nodes yields one route per reachable node, ranked by total cost and naming its landing
  node, and one eligibility predicate (active, not `false_positive` or `fixed`, not `refuted`, no
  exploitation of its own) now governs both the price and the opportunity hints, so a closed
  finding is no longer hinted at. An exploited finding is named as already run with its foothold
  rather than priced, and an ineligible one says which condition refused it. `exploit_allowed:
  false` returns the positioning routes with the exploit step omitted. (#99)
- Parser tools: the six artifacts a red team actually produces — nmap XML, nuclei JSONL,
  sqlmap logs, gobuster output, CrackMapExec/NetExec logs, and BloodHound collector JSON —
  are read by harness-side tools (`nmap_parse`, `nuclei_parse`, `sqlmap_parse`,
  `gobuster_parse`, `cme_parse`, `bloodhound_parse`) into engagement state: one extractor
  per format, one atomic op batch, one receipt, with skipped records reported and never
  guessed. A parse cannot take the scanner's word for it — an open port is a fact, not a
  finding, and no parse escalates status or verification. Scanner output lands in
  `.styx/out/`, which activation creates and gitignores, and the harness notices what
  nobody parsed: argv sniffing plus an artifact watch put a
  `pending parse: <artifact> → <parser>` directive in the state digest and a count in the
  status bar, a nudge and never a block. Denied in safe mode, allowed and audited in
  engagement mode, and available to every subagent preset. (#80)
- Attack-path suggestions: `attack_path_suggest` answers the cheapest costed routes from the
  access an engagement already holds to a target host or service, ranked by an integer model
  (base cost × confidence × static per-mechanism OPSEC noise) with deterministic tie-breaking.
  It searches a capability projection derived on read from the relationship graph — never a
  second record — using Dijkstra plus Yen's algorithm for the three cheapest loopless routes,
  bounded by node, step, and per-path caps. The only footholds a route can start from are the
  ones the engagement actually holds: an exploit already in the record is provenance on the
  foothold it produced, so no route is priced around exploitation, and the model is never
  handed an exploit it cannot see. An unresolvable target is an error naming the candidates, and
  an unreachable one returns a structured negative instead of an empty list — the nodes closest
  to the target, plus the unrun findings sitting on nodes current access can already reach. The
  tool is advisory by construction: it returns text, and the harness never schedules or
  pre-authorizes a suggested step. Denied in safe mode, allowed and audited in engagement mode,
  and available to every subagent preset. (#82, #95)
- Engagement state: a per-engagement record of what was observed — hosts,
  services, credentials, access, segments, findings, and the typed relationship
  graph over them — kept as one schema-versioned JSON document outside the
  conversation, written atomically under a pid-checked lock. The model reaches
  it through two audited tools, `state_query` and `state_update`, whose typed
  ops are the only write path, so provenance is harness-stamped and a finding
  cannot be verified before it has evidence. Because the record lives on disk,
  compaction can never touch it; a digest of it is appended to the prompt when
  state changes, and the engagement-end notes in STYX.md are generated from it.
  Both tools are denied in safe mode, where there is no store to touch, and
  allowed and audited in engagement mode. (#78)
- Model reasoning prints dimmed inline as part of the transcript: thinking
  streams above the answer while a turn runs, commits to the scrollback ahead
  of the answer it explains, and stays visually distinct from both answers and
  tool output. A subagent's reasoning prints dimmed inside its block the same
  way. (#72)
- Typing `/` opens an inline command menu over the harness's command registry:
  it filters as you type, up/down move the selection, Tab completes the command
  name, and Enter runs the highlighted command. `/model`, `/resume`, and `/theme`
  now open a modal picker instead of printing a list to type an id from, and
  `/help` is generated from the same registry, so a new command is documented,
  listed, and offered a picker from one declaration. `/theme` chooses the dark
  or light scheme or hands the choice back to the terminal background. (#71)
- The input line is a real editor: the cursor moves and edits mid-line, word
  navigation and selection follow the usual readline keys, and up/down recall
  previous prompts (the draft in progress is restored on the way back down).
  Live prompt cards stay modal, so an open card never moves the cursor. (#67)
- `Escape` aborts the turn in flight and returns the prompt without leaving
  styx; the interrupted turn prints as an abort and stays resumable, and its
  partial answer is kept in the scrollback. While nothing is running, `Escape`
  clears the input line. `ctrl-c`/`ctrl-d` still quit. (#68)
- Assistant answers print as formatted markdown: headings, lists, tables, inline
  code, fenced blocks, and links render in scrollback, tinted from the dark or
  light theme in force. Text still streams raw while a turn is in flight; the
  committed line is the rendered form. Subagent answers render the same way
  inside their block. (#69)
- Tool results, diffs, and subagent transcripts print in full into the
  scrollback instead of stopping at 20 lines with no path to the rest; a
  finished subagent block always prints its whole transcript, while a
  still-running one shows its recent tail in the live region. A pathological
  output (a multi-megabyte read, say) elides behind a marker that points at the
  session log, so one call cannot flood the terminal. (#70)

### Fixed

- The startup wordmark no longer leaves blank lines above it. The banner printed through
  Bubble Tea's print-above path, which scrolls the screen once per printed line; before the first
  frame the renderer has no tracked cursor position and the screen above is still empty, so every
  banner row scrolled a blank line into the scrollback. The wordmark is now written directly to
  the terminal before the program starts, keeping the 96-column guard and the bottom-right
  version stamp.
- Re-detecting a finding no longer overrules the operator. A parser's re-scan sends a finding
  without a status or verification, and `upsert_finding` read those absences as `detected` and
  `unverified`: a confirmed, verified finding was silently demoted on the next scan, and a
  `fixed`, `false_positive` or `risk_accepted` one made the transition illegal, which refused
  the whole atomic batch — losing the hosts and services that scan had just observed. An
  omitted status or verification now leaves an existing finding's judgement alone while a new
  one still starts `detected` and `unverified`, so a re-scan refreshes `last_seen` and appends
  evidence, exactly as the parser contract promises.

## [v0.2.1] - 2026-10-07

### Changed

- The STYX AGENT wordmark is a new design, and the startup banner now renders
  on terminals at least 96 columns wide (down from 109); narrower terminals
  still skip it rather than wrap or truncate. The README logo is the same art.
- The TUI prints committed transcript lines once into the terminal's own
  scrollback and keeps only a fixed bottom live region, rather than retaining
  an alternate screen with a height-trimmed transcript: native scrollback and
  search work again, `/clear` drops the model context without rewriting what
  has already printed, and a still-live subagent block stays animated in the
  live region until its run ends and commits. (#84)
- `allow-session` now grants the tool for the rest of the session instead of
  only the parameters that prompted; an out-of-scope target or a destructive
  call still prompts on every attempt. (#85)
- `/skills` is a pure listing: it no longer advertises `/<skill-name>`
  invocation and the matching `/help` line is gone (invocation still works).
  (#85)

### Fixed

- A tall committed block (for example the `/skills` listing) could leave its
  overflow as blank scrollback, because the print-above path cannot insert
  more lines than the screen height; committed lines now print in chunks
  bounded by the terminal. (#85)

## [v0.2.0] - 2026-10-06

### Added

- The STYX AGENT startup wordmark, tinted with the active theme and stamped with
  the running version, rendered once at the top of the initial transcript on
  terminals at least 109 columns wide (narrower terminals skip it rather than
  wrap or truncate). (#64)

### Changed

- The harness now starts without a reachable model provider. A missing
  `DEEPSEEK_API_KEY` or a model the provider does not serve no longer refuses
  startup: the failure surfaces at its point of use as a recoverable turn error,
  the status bar shows a degraded marker, and a later prompt retries — so a
  transient outage or a corrected credential recovers without a restart.
  Safety-critical refusals (invalid config, a refused or stale engagement file)
  stay fatal at startup. (#55)

### Fixed

- `/quit` and `/exit` were a no-op in the TUI: they set the quit flag but never
  emitted the Bubble Tea quit message, so the program ran on. Both now exit
  exactly as ctrl-c does. (#62)

## [v0.1.1] - 2026-10-05

### Fixed

- The `skill` tool declared its free-form arguments as a bare object, which
  DeepSeek strict mode rejects outright (`An object with no properties is not
  allowed`). Because the tool is sent on every request, every turn failed with
  `400 Bad Request` whenever any model-invocable skill was discovered. The
  arguments are now carried as a JSON object string (`args_json`), matching
  `propose_plan`'s `params_json`, and decoded by the handler. (#51)

## [v0.1.0] - 2026-10-05

Initial pre-alpha release: the tracer-bullet harness runs end to end.

### Added

- One hand-rolled agent loop with a byte-stable system prompt, a bounded turn
  cap, and parallel-dispatch caps.
- The policy engine: the single allow/prompt/deny choke point, a project rule
  overlay, and an audit write on every call.
- Built-in tools: `read_file`, `write_file`, `edit_file`, `glob`, `grep`,
  `bash`, `code_exec`, `web_fetch`, `ssh_logs`, `propose_plan`,
  `dispatch_subagent`, and the `skill` tool.
- Dual-mode safety: safe mode by default; engagement mode unlocked through the
  strict engagement gate (scope pins and rules of engagement).
- Container-isolated exec with host-edge egress enforcement and a visible
  degraded-isolation fallback.
- MCP servers over stdio, exposed as ordinary audited tool descriptors.
- Skill packs (coding, red team, reverse engineering, blue team) and SKILL.md
  agent skills.
- Streaming TUI: inline diffs with per-diff accept/reject, permission cards, plan
  approval, a status bar, themes, sessions with `/resume`, context compaction,
  and cost tracking.
- Persistence: session JSONL logs, the audit trail, and STYX.md project memory.
- Distribution: goreleaser Linux/macOS archives with keyless-cosign-signed
  `SHA256SUMS`, a Homebrew tap, and a Linux install script.

[Unreleased]: https://github.com/mobley-trent/styx-agent/compare/v0.4.0...HEAD
[v0.4.0]: https://github.com/mobley-trent/styx-agent/releases/tag/v0.4.0
[v0.3.0]: https://github.com/mobley-trent/styx-agent/releases/tag/v0.3.0
[v0.2.1]: https://github.com/mobley-trent/styx-agent/releases/tag/v0.2.1
[v0.2.0]: https://github.com/mobley-trent/styx-agent/releases/tag/v0.2.0
[v0.1.1]: https://github.com/mobley-trent/styx-agent/releases/tag/v0.1.1
[v0.1.0]: https://github.com/mobley-trent/styx-agent/releases/tag/v0.1.0
