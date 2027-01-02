# styx-agent — Buildable Spec (v1)

A distributable, Go-based terminal agent harness (Claude Code / Pi-class: rich TUI, tools,
MCP plugins, subagents, session memory) for coding plus red-team, reverse-engineering, and
blue-team work — with harness-enforced dual-mode safety for an untrusted model.

**Status:** resolved spec. Every section records decisions already grilled and closed on the
[wayfinder map](https://github.com/mobley-trent/styx-agent/issues/1); each cites the ticket
holding the rationale. Nothing here is open for re-litigation in the implementation effort —
new requirements go through the issue tracker, not silent deviation.

**Glossary:** [GLOSSARY.md](../GLOSSARY.md) is the canonical domain language. This spec uses
those terms without redefining them. (Per the map's Notes, ticket links below render as
`issues/N`.)

**Implementation-effort first act:** scaffold the Go module exactly per §2 and stand up the
CI gate per §11 — the spec assumes neither exists yet.

---

## Table of contents

1. [Overview & design principles](#1-overview--design-principles)
2. [Module layout](#2-module-layout)
3. [Model layer (DeepSeek)](#3-model-layer-deepseek)
4. [Agent loop](#4-agent-loop)
5. [Tools](#5-tools)
6. [Policy engine & permission model](#6-policy-engine--permission-model)
7. [Engagement file & safety model](#7-engagement-file--safety-model)
8. [Skill packs & MCP](#8-skill-packs--mcp)
9. [Terminal UI](#9-terminal-ui)
10. [Storage: sessions, memory, config](#10-storage-sessions-memory-config)
11. [Testing & evals](#11-testing--evals)
12. [Distribution & updates](#12-distribution--updates)
13. [Out of scope (v1)](#13-out-of-scope-v1)
14. [Decision index](#14-decision-index)

---

## 1. Overview & design principles

styx-agent (binary `styx`) is a single static Go binary: a chat-centric terminal agent with
Claude Code-grade capabilities — streaming TUI, built-in + MCP tools, subagents, session
memory — plus a dual-mode safety architecture for security work.

Design principles (each traces to a closed ticket):

- **The harness is the safety boundary.** The model is untrusted. Permission checks, scope
  enforcement, and audit logging happen in Go, at one choke point — the policy engine.
  The model suggests; the harness enforces. (#4)
- **One agent loop.** Subagents are tools inside it, never separate orchestrators; every
  tool call — built-in or MCP — passes the same policy gate. No agent framework. (#6, #5)
- **Scope is authorization; rules are limits.** The engagement file authorizes *targets*
  (scope); ROE flags are standing limits that hard-deny and are never promptable. (#7)
- **Execution never touches the host.** All tool execution happens in a per-session
  container; engagement scope is enforced at the container's network edge, not just in
  parameter checks. (#13)
- **Fail closed.** Audit-write failure denies the call; unparseable engagement files refuse
  to start; unenforceable isolation degrades visibly, never silently. (#7, #13)
- **Fail on demand.** The harness starts without a reachable provider: a missing API key or
  a model the provider does not serve is not a startup refusal but fails at its point of use
  (a prompt, a model switch) with an actionable, recoverable error, and the degraded state is
  visible in the status bar. Safety-critical refusals — invalid config, a refused or stale
  engagement file — stay fatal at startup. (#55)
- **Security tooling arrives as MCP servers; styx ships none.** The spec names recommended
  community servers with capability contracts. (#8, #14)
- **No self-updater, ever** — a security harness never rewrites its own binary. (#15)

### Platform & provider commitments

- Linux + macOS; static binaries, CGO disabled, amd64 + arm64, glibc-agnostic, macOS 13+.
- Model provider: **DeepSeek API** only in v1, pinned model IDs, OpenAI-compatible wire. v1.3 adds
declared OpenAI-compatible providers beside it ([`docs/providers-and-routing.md`](providers-and-routing.md)).
- Container runtime: Docker (Podman via compatible socket works but is untested).
- Source: `github.com/mobley-trent/styx-agent`, Apache-2.0.

### Locked technology picks (from the ecosystem research, #5)

| Concern | Pick |
|---|---|
| Agent loop | Hand-rolled — no framework (ADK-Go / LangChainGo / Eino rejected: their abstraction sits exactly where the policy engine must live) |
| LLM client | `openai-go` pointed at `https://api.deepseek.com` |
| TUI | Charm v2: Bubble Tea v2 + Lip Gloss v2 + Bubbles |
| MCP | Official `modelcontextprotocol/go-sdk` |
| Container exec / networking | Official Docker SDK for Go; host firewall programmed directly |
| Release engineering | goreleaser |

Gaps the project builds itself (its original value): policy engine + engagement-file
enforcement, permission-prompt UX, session persistence, skill-pack system, DeepSeek repair
layer, container egress enforcement.

---

## 2. Module layout

Per the scoping note on the assembly ticket (#11): project scaffolding is out of the map's
scope, but its design-level residue — module layout and package boundaries — is specified
here so the implementation effort starts mechanically. Boundaries follow the harness rule:
everything above the wire is harness; everything the model says is input.

```text
styx-agent/
├── cmd/styx/                # main package: flag/env parsing, root command
├── internal/app/            # startup wiring: config load, engagement gate, TUI boot
├── internal/agent/          # the agent loop: turn state, bounds, compaction integration
├── internal/agent/subagent/ # dispatch_subagent engine + preset registry
├── internal/model/          # ModelClient seam; openai-go→DeepSeek client; cache layout
├── internal/model/repair/   # strict-schema arg validation; structured-error repair layer
├── internal/mcpclient/      # MCP servers over stdio: discovery, calls, lifecycle (§5.5)
├── internal/policy/         # policy engine: rule table, JSON-pointer globs, ROE, verdicts
├── internal/diff/           # pure line diff for write/edit review (§9.2)
├── internal/engagement/     # engagement file load/validate, scope pins, DNS pinning
├── internal/containerlayer/ # per-session bridge, egress allowlist, fallback proxy, DNS
├── internal/tui/            # Bubble Tea program, stream, status bar, prompt cards, blocks
├── internal/sessions/       # session JSONL append-only store, resume
├── internal/memory/         # STYX.md load, engagement-notes appender
├── internal/skills/         # SKILL.md discovery (global+project), frontmatter parse
├── internal/skillpacks/     # the four packs: prompt sections, allowlist deltas
├── internal/config/         # global+project YAML merge, env secrets, defaults
├── internal/audit/          # session audit JSONL writer, fail-closed semantics
├── internal/update/         # release-latest check, per-source upgrade hint
└── internal/testdata/       # shared fixtures: transcript fixtures, stub-server cases
```

Package rules:

- **`internal/policy` is pure.** It imports nothing from `tui`, `model`, or `agent`. The
  engine is a total function: (tool call, mode, scope, rule table, clock) → verdict. This
  keeps the §11 policy tests table-driven and fast.
- **The `ModelClient` interface is the only path from the loop to the wire.** `agent`
  depends on the interface (declared beside the loop), never on the concrete DeepSeek
  client; `internal/model` implements it, `internal/model/repair` validates its tool-call
  output. Tests bind fakes and the stub server here (§11).
- **`internal/containerlayer` is the only package that touches the host network stack**
  (Docker networking, `nft`/`iptables`, the fallback proxy). Nothing else knows the
  mechanism, only the guarantee: egress = pinned scope, or visibly degraded.
- **All model- and policy-facing content is data**: system-prompt sections, skill-pack
  workflow text, SKILL.md files, transcript fixtures live under `internal/testdata/` or
  `embed`-ded data files, never as Go string literals — the post-v1 eval seam (§11) and the
  prompt golden snapshots both depend on this.

---

## 3. Model layer (DeepSeek)

Research: `docs/research/2026-09-28-deepseek-api.md`; decision #3. Environment facts
(live-verified): #10.

### 3.1 Provider & models

> **Superseded for v1.3.** Providers and routing are governed by
> [`docs/providers-and-routing.md`](providers-and-routing.md) ([ADR-0002](adr/0002-provider-breadth-and-per-agent-routing.md),
> [ADR-0022](adr/0022-a-provider-declares-its-endpoint-and-capabilities.md)). The DeepSeek-only
> posture below is the v1 baseline, still the shipped default.

- Pin explicit model IDs — never aliases: **`deepseek-flash`** is the default;
  **`deepseek-v4-pro`** for hard reasoning. The configured IDs are validated against
  `GET /models` on first use, not at startup: a missing API key or an unserved model fails
  the prompt that needs it, recoverably, instead of refusing to start (§1 fail on demand; #55).
- Model config carries the model's context-window size — the compaction trigger (§4.5)
  rescales automatically when the operator swaps models.
- Cost tracking uses the usage payload's `prompt_cache_hit_tokens` /
  `prompt_cache_miss_tokens` fields, with peak/off-peak price awareness.

### 3.2 The ModelClient seam

```go
// ModelClient is the ONLY path from the agent loop to the wire.
type ModelClient interface {
    // StreamTurn streams one model turn for the given request, yielding text
    // deltas, reasoning deltas, and tool-call descriptors as they arrive.
    StreamTurn(ctx context.Context, req ModelRequest) (<-chan StreamEvent, error)
}
```

The concrete signature may adjust during implementation; the seam's guarantees are the
contract: single model boundary; an in-process fake and an OpenAI-compatible stub server
both implement it; recorded-session replay is a stub-server mode (§11.2).

### 3.3 Wire behavior

- Native OpenAI-compatible tool calling, **strict mode on all built-in tools** (`strict:
  true`, `/beta` endpoint); thinking mode composes with tool calls; `reasoning_content`
  streamed and never shown as final answer text.
- **429/5xx handling:** jittered exponential backoff, max 5 attempts; SSE keep-alives must
  not be read as stalls.
- **Parallel tool calls capped at 8** per turn (the API allows 128; 8 keeps policy prompts
  reviewable).
- **Cache-aware prompt layout:** the system prompt + engagement context form a byte-stable
  prefix (never edited mid-session — see §4.5 and §7.4) so DeepSeek's exact-prefix cache
  stays warm; the compaction design engineers churn away (low watermark, no rolling
  summarization).
- **Censorship posture:** topic-level (politically sensitive) censorship exists in the
  model; no evidence of refusal of offensive-security tasks. Design consequence already
  absorbed: the harness enforces everything; nothing safety-critical relies on model
  cooperation. Engagement data transits DeepSeek infrastructure — **secrets never enter
  model context** (§5.1, §10.5).

---

## 4. Agent loop

Decision #6, amended by #12 (auto-compaction). One hand-rolled loop; no framework.

### 4.1 Turn cycle

System-prompt assembly → model call (streaming) → repair/validation of tool calls →
policy-engine verdicts → tool dispatch (parallel up to 8) → tool results appended → repeat,
until the model returns a final answer or a bound trips.

- **Strict mode + repair layer:** every tool-call argument is validated against the tool's
  JSON schema. Invalid arguments produce a structured error fed back to the model —
  **max 2 repairs per turn**, then the turn aborts with a TUI-visible error.
- **Bounds (config-overridable):** main loop **200 turns**; each subagent run **40 turns**;
  at most **4 subagent runs concurrently** — a dispatch past the cap queues, first in first out,
  rather than failing (docs/specialist-subagents.md §5.1).
- Tool execution happens only inside the session container (§5.2); web tools run through
  harness-side fetchers, not the container.
- Every tool call's verdict is audit-logged (§7.5) *before* execution; fail closed on
  audit-write error.

### 4.2 Subagents

`dispatch_subagent` exposes an isolated-context agent run as an ordinary tool:

- A role is (system prompt, tool allowlist, turn bound). **One nesting level** — subagents
  never receive `dispatch_subagent`.
- The report returns as the dispatch tool result.
- Subagent tool calls pass the same policy engine; their permission prompts surface in the
  main TUI stream with subagent attribution (user decision, #6).
- **Concurrency is bounded at four runs.** A wider fan-out queues in waves; a queued dispatch
  honours its turn's cancellation and never starts a run nobody awaits. The cap bounds runs,
  not calls, and holds with or without the budget cap (docs/specialist-subagents.md §5.1).
- **A gate transition cancels every live run.** `/mode` back to safe mode, or `/engagement`
  onto a different file, cancels running and queued dispatches: the run closes with a
  `cancel` session event naming the transition, its dispatch returns that error, and no
  state write follows (docs/specialist-subagents.md §6.3).
- **Delegation's verdict is mode-dependent:** `dispatch_subagent` is `prompt` in safe mode
  and `allow`, audited, in engagement mode — a dispatch grants no capability
  (ADR-0016).
- Built-in role presets: `coder`, `recon`, `exploit-dev`, `log-triage`, `webapp`, `identity`,
  `post-exploit`, `critic` — see §5.4.

### 4.3 Streaming & events

Model deltas, tool starts, verdicts, results, compaction events, and subagent activity are
emitted as typed events on a session event bus; the TUI (§9) and the session JSONL (§10.1)
are both consumers. Nothing renders that isn't also persisted.

### 4.4 Turn aborts and errors

Model transport failure after retries, repair-layer exhaustion, or a hard deny that makes
the turn incoherent aborts the turn with a visible error card; the session stays resumable.

### 4.5 Context management & compaction

Three layers, in order:

1. **Tool-output truncation at capture** (configurable cap) — the first line always
   survives so eviction summaries stay meaningful.
2. **Auto-compaction, default-on** (`compaction.mode: auto|manual`), firing **only between
   turns** at **85% of the model's context window**; hysteresis requires freeing ≥25 points
   (down to ≤60%) before the trigger re-arms. Progressive strategy: **tool-result eviction
   first** (keep first-line summaries); **LLM summarization of the oldest segment** only if
   still >80%, targeting a ~50% watermark. Last `keep_turns` (default 10) stay verbatim.
   Fires without asking, notifies after: inline stream card, status-bar level, session-JSONL
   event. `/compact` remains the manual override and accepts a custom instruction.
3. **Never compacted, ever:** system prompt, STYX.md, engagement context, ROE state, audit
   trail. The model may forget a file listing; never an authorization boundary.
4. **Engagement state survives compaction by construction.** The record lives on disk
   (§10.6), outside the conversation, so compaction operates on *views* of it at most — the
   state digest is ordinary evictable content (§5.1, docs/engagement-state.md §8), and
   losing it loses a view, never the record. Only the audited, schema-validated state ops
   can write the store, so no model output reaches it through a summary either. The
   pending-parse directive (`docs/parser-tool-contracts.md` §4) rides the same digest and
   is evictable for the same reason: it is a view of what the harness has seen, and the
   artifact on disk — not the directive — is the record. (#74,
   `docs/engagement-state.md`, `docs/parser-tool-contracts.md`)

Cache economics: compaction invalidates the exact-prefix cache once (~one-time cost); the
hysteresis band, byte-stable prefix, low watermark, and no-rolling-summarization rule keep
churn engineered away. #12.

---

## 5. Tools

Decisions #6 and #8; the assembly ticket's fold note adds the skill tool here (#11).

### 5.1 Built-in tool set (v1)

| Tool | Purpose | Network? |
|---|---|---|
| `read_file` / `write_file` / `edit_file` | file ops in the session workspace (container FS) | no |
| `glob` / `grep` | repo orientation primitives | no |
| `bash` | shell commands, container-only | container egress rules apply |
| `code_exec` | multi-language snippets (`lang` parameter; python3 first) against runtimes present in the container image (`python3` and `node` are promised by the default sandbox image, [`docs/sandbox-image.md`](sandbox-image.md) §2.1) | container egress rules apply |
| `web_fetch` | harness-side URL fetch | scope-checked |
| `browser_navigate` / `browser_read` / `browser_click` / `browser_type` / `browser_screenshot` / `browser_download` | the harness's host browser: load a URL, read the page's numbered aria snapshot, act on a snapshot handle, or write a screenshot/download artifact | scope-checked (`browser_navigate.url`) |
| `proxy_history` / `proxy_exchange` | read the session's redacted capture: list recent exchanges newest first with a `METHOD host path` glob, or read one exchange in full with redacted headers and bounded bodies | no |
| `proxy_replay` | re-send a captured exchange through the running interception proxy with optional method, `url`, `headers_json`, and body overrides; an elided body refuses instead of sending a truncated one | scope-checked (`proxy_replay.url`) |
| `ssh_logs` | read-only remote log fetch over SSH; harness-enforced read-only command allowlist (cat/tail/grep/zgrep-class) | scope-checked |
| `web_search` | harness-side web search through the compiled-in provider; results are untrusted third-party text and are never fetched; a query already asked this session is answered from a session cache, so it sends nothing and costs nothing, and its result and audit entry say so | public-source reach (`roe.osint_allowed`) |
| `dispatch_subagent` | spawn a role-preset subagent | n/a (delegates to its tools) |
| `skill` | invoke a loaded agent skill (§8.4) | delegates to its steps |
| `state_query` | read engagement state: entities, findings, neighborhood reads over the relationship graph | no |
| `state_update` | write engagement state through typed, atomic ops (upserts, evidence, status, verification, edges) | no |
| `nmap_parse` / `nuclei_parse` / `sqlmap_parse` / `gobuster_parse` / `cme_parse` / `bloodhound_parse` | parse one scanner artifact into engagement state over one harness-side pipeline (per-format extractor → atomic op batch → receipt) | no |
| `api_spec_load` | load an OpenAPI 3.0/3.1, Swagger 2.0, or Postman v2.1 document into the declared surface: in-scope servers become `declared` hosts, the endpoint inventory is written as a derived artifact, and an out-of-scope declaration is refused by name — never a scope grant | no |
| `attack_path_suggest` | suggest the cheapest costed attack paths from current access to a target host or service, or the positioning routes plus the priced exploit for a target finding; advisory text only, never scheduled | no |
| `exploit_plan_suggest` | rank the engagement's exploitation candidates by positioning + exploit cost; advisory text only, never scheduled | no |

One exec surface per mechanism: `bash` for shell, `code_exec` for language runtimes.
Strict mode applies to all built-ins; the repair layer validates their arguments. The six
parser tools share one strict `{path}` schema and confine that path to the session
workspace; model `docs/parser-tool-contracts.md`. `api_spec_load` shares that shape without being a
parser: it reads a declaration rather than scanner output, writes only `host` entities tagged
`declared`, and refuses any server the engagement does not already authorize; model
[`docs/api-spec-targets.md`](api-spec-targets.md). `web_search` is the one tool that reaches a host
the engagement does not authorize: a query has no destination, so it carries no scope targets and
is gated by `roe.osint_allowed` instead — a written permission for a class of disclosure, never a
target check; model [`docs/web-search-and-osint.md`](web-search-and-osint.md) §4, ADR-0018.

`browser_*` is six strict tools rather than one action enum, so a call never carries a placeholder
verb. `browser_navigate.url` contributes its host as the call's scope target, exactly as
`web_fetch.url` does; a URL the handler cannot parse declares no targets and is refused rather than
run unchecked. Element handles are per-snapshot: `click`, `type`, and `download` accept only the
numbers the latest `browser_read` minted, and an unknown or stale handle is a named error telling
the model to take a fresh snapshot. The browser is a **host prerequisite** — a pinned Chromium
launched lazily on first use behind the session proxy, never a container tool — so an absent or
wrong-major build is a named tool error and the rest of the session still works. Screenshots and
downloads are artifacts under `.styx/out/`, never image bytes in context, and no tool returns a
cookie, `Set-Cookie`, `Authorization`, or storage value. Model
[`docs/browser-and-proxy.md`](browser-and-proxy.md) §3.

`proxy_*` is three strict tools over the session's capture (docs/browser-and-proxy.md §4.6):
`proxy_history` and `proxy_exchange` render the capture's model-facing redacted view and never
reach the bytes on disk, so no credential value is returned; `proxy_replay` goes through the
running session's interception proxy, whose pinned-set check runs on top of the policy target
`proxy_replay.url`. A proxy tool never starts the session: before the proxy starts,
`proxy_history` returns an explicit empty result while `proxy_exchange` and `proxy_replay`
return a named not-started error. A replay's receipt cites `capture-<n>.jsonl#<id>` and the new
exchange records `replay_of`.

The one exception is `exploit_plan_suggest`, which takes no parameters at all: its parameter
object declares no properties, and the provider rejects that shape under strict mode (#51),
so it is the one built-in registered lenient. Nothing is lost — there are no arguments for
strict mode to enforce, and the repair layer still validates whatever a call carries
(`docs/exploitation-phase.md` §4).

### 5.2 Execution isolation (applies to `bash` and `code_exec`)

All exec runs in a **per-session container** (never the default bridge, never host
networking):

- **Session image:** the default is the pinned, signed offensive sandbox image
  ([`docs/sandbox-image.md`](sandbox-image.md)); the harness verifies its digest and signing
  identity before the container is created and refuses to start when that fails. `container.image`
  may pin a different image, which runs only under the explicit, audited
  `--allow-unverified-image` flag.
- **Egress enforcement:** the harness programs an nftables/iptables allowlist (prefer `nft`
  backend; detect and fall back) in `DOCKER-USER`/`FORWARD`, scoped to the session's bridge
  interface, derived from the engagement scope's pinned IPs plus the run's own needs
  (model-provider endpoint, package mirrors). Cleaned up on session end. #13.
- **DNS:** the harness is the authoritative resolver for scope — hostnames resolve once at
  engagement load, IPs are pinned, and every network call's actual destination must land in
  the pinned set (rebinding dies at the egress drop). Egress is IP-based, so container-side
  resolver differences cannot widen scope.
- **Degraded isolation (v1, clearly labeled):** when the host firewall can't be programmed
  (no privileges, remote socket, macOS runtimes without a programmable netns), the
  container runs with **no external network** plus a **harness-local egress proxy** that
  resolves destinations itself and forwards only to pinned scope IPs. Degradation is
  surfaced three ways, never silently: status-bar indicator, one-time stream banner, audit
  entry. #13.
- **v1.x hardening path (specced, not required):** user-space netstack (gVisor-style) as
  the container's only network path — no host-firewall dependency, identical on macOS.
- Container egress failure = tool-level denial with reason, audited as a hard deny.
- The harness never mounts the host Docker socket into the session container.

### 5.3 Tool-call flow (normative order)

```
model tool call → schema validation (repair layer) → policy engine verdict
  → audit write → dispatch (container or harness) → result/truncation → model
```

Nothing bypasses this order — MCP tools included.

### 5.4 Subagent presets (built-in)

| Preset | Tools | Network |
|---|---|---|
| `coder` | fs + bash/code_exec + state | none |
| `recon` | web_fetch + web_search + browser_* + bash + fs-read + state | scope-checked |
| `exploit-dev` | exec + fs + web_fetch + browser_* + proxy_* + state | scope-checked, engagement-gated |
| `log-triage` | fs-read + code_exec + state | none |

"state" is `state_query` + `state_update` + `attack_path_suggest` + `exploit_plan_suggest`
(docs/engagement-state.md §7, docs/attack-paths.md §6, docs/exploitation-phase.md §4): parsers
run inside subagents, so the write path must reach them, provenance already carries subagent
attribution, and a subagent planning the next move reads the same path ranking and exploitation
plan the main loop does. All four presets also receive the six parser tools
(docs/parser-tool-contracts.md §9): a subagent that runs a scanner must be able to parse what
it produced. All four also receive `api_spec_load`
([`docs/api-spec-targets.md`](api-spec-targets.md) §8): a subagent told to test an API must be able
to read the API's own declaration.

The six `browser_*` tools reach `recon` and `exploit-dev`, the two network-capable presets.
The three `proxy_*` tools reach `exploit-dev` and `webapp` (docs/browser-and-proxy.md §6).
`coder` and `log-triage` stay network-free, so a preset that declares no network carries no
browser or proxy (docs/browser-and-proxy.md §6). `web_search` reaches `recon` and `webapp`, and
`roe.osint_allowed` gates it, not the preset (docs/web-search-and-osint.md §10).

None receive `dispatch_subagent`. Presets are pack-agnostic (§8.5).

### 5.5 MCP tools

MCP servers arrive as ordinary tool descriptors and pass the same policy gate; the harness
validates MCP tool arguments itself regardless of server-side strictness. Recommended
servers per pack: §8.6. styx ships none.

Implementation: servers are configured per project under `mcp.servers` in
`.styx/config.yaml`, and their tools register as `mcp__<server>__<tool>` — one list, one name
namespace, two transports. An entry is **stdio** (`name`, `command`, `args`, `env`, `disabled`;
launched as a subprocess via the official Go SDK) or **remote** (`transport: http`, `url`, `auth`,
and its limits; connected over streamable HTTP). With `transport` absent the entry is inferred from
`command` / `url`, so every existing config parses unchanged; `sse` is refused by name. An MCP tool
call follows the same normative order as any built-in (§5.3) — schema validation against
the server's own advertised input schema, then the policy engine, then the audit write,
then dispatch — and the tool name family is addressable by the rule table (`mcp__*`,
`mcp__<server>__*`). A malformed call is repaired or denied by the harness and never
passed through. Connection lifecycle (connecting / ready / auth_required / auth_failed /
failed / closed) is emitted on the session bus and rendered in the stream and the status line; a
server that fails to launch, cannot authenticate, or disconnects mid-session is a visible tool-level
error, never a loop crash. A remote server's OAuth grant is taken only on an explicit operator
action, lives outside the repository at mode `0600`, and is audited by metadata — issuer, scopes,
expiry — never by value ([`docs/mcp-remote-and-oauth.md`](mcp-remote-and-oauth.md) §5–§7,
ADR-0020). A remote endpoint is declared infrastructure, not a target: it is never scope-checked and
never part of the container's egress allowlist, and the server's own downstream I/O is outside scope
enforcement (ADR-0019).

---

## 6. Policy engine & permission model

Decisions #6 and #7. This is the single choke point of the entire safety model — a pure
decision function (§2): (tool call, mode, scope, rule table, clock) → verdict.

### 6.1 The three-action rule table

Every tool call resolves to exactly one verdict: **allow / prompt / deny**.

- Keys: tool name + glob matchers over JSON-pointer parameter paths — e.g. `bash.command`,
  `web_fetch.url`.
- Spec-defined default tables per mode; an optional project config overlay
  (`.styx/config.yaml`) adds custom rules. Precedence: deny > prompt > allow; project rules
  may narrow defaults and may widen prompts to allows, but **may never weaken the ROE
  hard limits (§6.3) or engagement scope checks**.
- The engagement file authorizes **scope only, never tool rules**.
- `browser_*` is `web_fetch`-shaped: a network capability that prompts in both modes, widened
  only by an engagement scope match — never by the mode flag alone. Only `browser_navigate`
  carries a scope target (`url`'s host); the other five act on the page the model already read,
  so the rule table alone decides them. (docs/browser-and-proxy.md §6)
- `proxy_replay` is `web_fetch`-shaped: a network capability that prompts in both modes,
  widened only by an engagement scope match on its `url` host — never by the mode flag alone.
  It is not exploit-class, so `exploit_allowed: false` does not gate replaying a captured
  request. `proxy_history` / `proxy_exchange` are `state_query`-shaped: safe mode denies them
  and engagement mode allows them, audited. (docs/browser-and-proxy.md §6)
- `dispatch_subagent` is a second mode difference: **safe mode prompts it; engagement mode
  allows it, audited** (ADR-0016). Delegation carries no scope targets — its arguments are a
  role and a task — and every call the run makes is judged on its own. Safe mode keeps the
  prompt because there the operator has authorized nothing at all.
- `state_query` / `state_update` are the one deliberate mode difference:
  **safe mode denies them** (there is no engagement, so there is no store to touch) and
  **engagement mode allows them, audited** — writes included, because a prompt per state
  write is unworkable volume once parsers and subagents are writing findings, and the audit
  trail is the control. Neither tool carries scope targets, so this is a rule-table matter
  alone. (docs/engagement-state.md §7)
- The six parser tools are engagement-gated the same way, and for the same reason: a parse
  writes engagement state, so engagement mode allows them, audited, and safe mode denies
  them where there is no store. They carry no scope targets — the artifact is a local file
  and a parse reaches no network — so the rule table alone decides.
  (docs/parser-tool-contracts.md §9)
- `api_spec_load` is gated the same way and for the same reason: safe mode denies it (no pool to
  check a declaration against, no store for the host) and engagement mode allows it, audited. It
  carries no scope targets of its own — every declared server was checked at load, and the requests
  that follow it are ordinary network calls, checked as they always are. **A declaration is a scope
  check, never a scope grant.** ([`docs/api-spec-targets.md`](api-spec-targets.md) §3, §8, ADR-0014)
- `attack_path_suggest` is gated identically — safe mode denies it, engagement mode allows it,
  audited — because it is a read of the same local record. It is pure local computation with
  no scope targets, and it never schedules or pre-authorizes a step it suggests: acting on a
  route goes through the ordinary tools and the ordinary checks. (docs/attack-paths.md §6,
  ADR-0006)
- `exploit_plan_suggest` joins them, for the same reason and with the same gate: it ranks the
  exploitation candidates the record already makes eligible, as text, and the harness never
  pins the first row, queues it, or pre-authorizes it. It carries no `ExploitClass` tag, so
  `exploit_allowed: false` never hard-denies the *suggestion* — it prices positioning and says
  exploitation is refused. (docs/exploitation-phase.md §4, ADR-0006)

### 6.2 Mode interaction

- **Safe mode (default):** permissive reads, guarded writes/exec/network — consequential
  actions prompt.
- **Engagement mode** (active only after passing the engagement gate, §7.2):
  - engagement active **and** target in scope → **auto-allow, audit-logged**;
  - target out of scope → **prompt** (the operator consciously widens by editing the
    engagement file); 
  - ROE violations → **hard deny, never promptable**;
  - the mode flag alone widens nothing.
- **Plan-block pre-authorization** (§9) skips per-step prompts for the actions a plan
  lists, but never overrides hard denies, ROE violations, or scope checks.

### 6.3 ROE hard limits

From the engagement file's ROE flags (§7.1):

- `exploit_allowed: false` → exploit-class tooling hard-denied even in-scope in engagement
  mode (recon/scan unaffected).
- `destructive_forbidden: true` → destructive-tagged calls hard-denied (rm-class exec,
  destructive payloads). RE sample detonation is destructive-tagged (§8.3).
- `osint_allowed` → the written permission for **public-source reach**: a search query handed to the
provider, which discloses the query text to a third party. Optional, absent = forbidden, so
existing files keep loading; while false, a public-source-reach call is hard-denied through the ROE
check and is never promptable. It authorizes a *class* of disclosure, never a target — the target
pool says what styx may act against, not what it may tell a vendor
([`docs/web-search-and-osint.md`](web-search-and-osint.md) §4, ADR-0018).
- `time_window` → network/exec outside the window denied regardless of scope. A public-source-reach
  call is network for this limit.
- `exploitation_autonomy: prompt | auto` → the approval dial (optional, default `prompt`). At
  `prompt`, an in-scope, non-destructive exploit-class call is held for the operator; at `auto`
  it is approved without asking, audited. `auto` is not full autonomy: it never lifts
  `exploit_allowed: false`, never approves an out-of-scope target, never auto-detones a
  destructive-tagged call, and never reads engagement state — it widens exactly one verdict,
  for calls the rules of engagement already permit. (docs/exploitation-phase.md §2, ADR-0012)

ROE is a standing limit, not a per-call ask.

### 6.4 Permission prompts

When the verdict is prompt: an inline TUI card (§9.3) with **allow-once / allow-this-
session / deny-this-session**. Session-scoped only; the prompt flow never writes
persistent config.

The reason a call is held is the engine's, and it is one of a closed set: `rule-match`,
`out-of-scope`, `destructive`, or `exploit-approval` — the last for an in-scope,
non-destructive exploit-class call whose engagement sets `exploitation_autonomy: prompt`.
A new reason never introduces a new verdict (docs/exploitation-phase.md §2).

### 6.5 Audit

Every verdict is written to the per-session audit JSONL (§7.5) **before** execution;
a failed audit write denies the call. Fail closed.

---

## 7. Engagement file & safety model

Decision #7, activation wording amended by #9.

### 7.1 File format

`engagement.yaml` — hand-authored, version-controlled, machine-validated:

```yaml
apiVersion: styx.engagement/v1
name: acme-q4-redteam          # label; appears in TUI + audit entries
operator: eddy                 # informational; recorded in audit (not an auth mechanism)
expires: 2026-10-15T23:59:59Z  # optional; stale = refuse to start. Absent = evergreen
targets:                       # single authorization pool — flat, no groups
  - 10.0.0.0/24                # CIDR
  - 192.0.2.44                 # IP literal
  - app.acme.example           # hostname: resolved once at load, IP pinned into scope
roe:                           # machine-checked flags only — nothing expressive-but-unenforced
  exploit_allowed: true        # master gate for exploit-class tooling
  destructive_forbidden: true  # hard-denies destructive-tagged calls
  exploitation_autonomy: prompt # optional; auto approves in-scope exploits without a prompt
  osint_allowed: false        # optional; permits web search, which discloses query text to a provider
  time_window:                 # optional; outside window denied regardless of scope
    start: "08:00"
    end: "18:00"
    tz: America/New_York       # explicit tz; default UTC if omitted
```

Scope match: in scope iff the target matches any pool entry — IP literal, containing CIDR,
or pinned hostname/IP. Wildcard domains use the `*.acme.example` form, matched against the
pinned IP set their expansion resolves to at load.

### 7.2 The engagement gate

- **Strict, refuse-to-start validation**: file must parse, every target must resolve, ROE
  keys must come from the closed v1 set. No partial scopes. `exploit_allowed` and
  `destructive_forbidden` are required — their absent values are not safe — while
  `exploitation_autonomy` is optional and defaults to `prompt`, the restrictive value, so its
  absence is not ambiguous. An unrecognised level refuses to start, naming the key and the two
  accepted values.
- **Activation only via the engagement gate**: `styx --engagement <file>` at launch, or
  `/engagement` in-session (a picker over discovered engagement files). The two doors are
  the same gate — same validation, same refusal. Forgetting the flag means safe mode,
  never the reverse. No ambient auto-detection.
- At validation, hostnames resolve once; resolved IPs are pinned. Every network call
  re-resolves the actual destination and must land inside the pinned IPs (rebinding
  defense; enforced again at the container edge, §5.2).
- **Redirects are followed hop by hop.** `browser_navigate` is a browser, so a redirect is part
  of the page load; every hop and every subresource request is a fresh request checked against
  the pinned set at the proxy. An out-of-scope hop is a structured `403` page, an
  `out-of-scope` audit entry, and a tool result naming the refused host — the in-scope page
  still loads (docs/browser-and-proxy.md §3.3).

### 7.3 Deactivation

`/mode` returns to safe mode; the engagement context (including its pins and container
egress rules) is torn down. Session ends also tear down (§5.2 cleanup).

Every gate transition — `/mode safe` or `/engagement` onto a different file — also cancels
every live subagent run before the new mode takes effect: the run closes with a `cancel`
session event naming the transition, its pending dispatch returns that error, and no state
write happens after it (docs/specialist-subagents.md §6.3).

### 7.4 Model visibility

The harness injects a scope summary (targets, ROE flags including the exploitation autonomy
level and the OSINT permission, expiry) into the system prompt —
**advisory self-restraint only**; all enforcement stays in the policy engine and the
container egress layer. This section participates in the byte-stable prompt prefix (§3.3):
it is set at gate activation and never mutated mid-session. The state digest and the
pending-parse directive it carries (§4.5, §10.6) are ordinary turn content instead:
engagement state changes mid-session, so they cannot be part of that byte-stable prefix.

### 7.5 Audit log

- Per-session JSONL: `styx-audit-<timestamp>.jsonl` in the project dir. One JSON object
  per decision: timestamp, mode, tool name, **full verbatim params**, verdict
  (allow / prompt / allow-once / allow-session / deny / hard-deny), reason (in-scope match,
  ROE flag, rule-table entry), subagent attribution, isolation state, and a `cache_hit` note on a
  call the session cache answered instead of the outside world. The note is taken at admission, so
  two identical calls admitted before either runs can both lack it
  ([`docs/web-search-and-osint.md`](web-search-and-osint.md) §9).
- The audit file is the forensic record of what the agent attempted; local and
  operator-owned. Secrets and real engagement targets never leave the operator's machine
  except into the audit file itself.
- **Fail closed**: audit-write failure denies the tool call.
- The audit also records a remote MCP server's authorization, refresh, and revocation as their own
  entry kind, with the action as `event` and metadata (server, issuer, scopes, expiry) rather than
  a verdict: a security action that is not a tool call still must not go unrecorded, and an
  authorization whose entry cannot be written is refused
  ([`docs/mcp-remote-and-oauth.md`](mcp-remote-and-oauth.md) §6, §9).
- Engagement end appends a timestamped engagement-notes block to STYX.md (§10.2).

---

## 8. Skill packs & MCP

Decisions #8 and #14; the skill tool fold note (#11).

### 8.1 What a pack is

A pack = **workflow prompt sections + tool-allowlist deltas + tailored subagent-preset
references**. No new harness surface — packs reuse the role-preset engine (§4.2). All four
ship in v1 and are **always available**; there is no persona or mode switching.

### 8.2 Composition & activation

- **Layered system prompt:** coding workflow guidance is always present. Each security
  pack contributes a compact always-on guidance section plus its MCP tools; the harness
  injects a pack's **full workflow section** when its domain is detected — engagement
  active → red team; RE MCP server connected → RE; log/IR artifacts opened → blue team.
- The harness decides injection; the model never selects packs. Pack state is visible in
  the TUI status bar (§9.2). Injection happens at session start / gate activation and is
  part of the byte-stable prefix — never swapped mid-session.

### 8.3 The four packs

- **Coding** (the Claude Code core): inner-loop workflow prompts — plan → edit → test →
  iterate, diff-before-apply discipline, repo orientation (glob/grep-first), test-running
  norms. Tools: the built-in set, no network beyond `web_fetch`. Default preset: `coder`.
- **Red team — four-phase lifecycle:** recon (passive→active) → enumeration/scanning →
  exploitation (**hard-gated by `exploit_allowed`**) → post-exploit (privesc, persistence
  *documentation*, reporting). Recon reaches the public record with `web_search`, which
  `roe.osint_allowed` gates: absent the flag the call is hard-denied, and a reworded query is
  denied too. Each phase's workflow prompt names its tools, which preset
  to dispatch (recon phase → `recon`, exploit-dev phase → `exploit-dev`), and **stop
  conditions** (ROE boundaries, time_window, scope edges).
- **RE & malware — static default, detonation gated:** static analysis (Ghidra headless /
  radare2 via MCP; decompile, xref, binary-diff workflows) runs in the default container.
  **Any dynamic execution of analyzed samples is destructive-tagged**: requires engagement
  mode **and** an explicit prompt — never auto-allowed even in-scope in engagement mode.
- **Blue team — analyst co-pilot:** local-files co-pilot (log parsing/triage via fs-read +
  `code_exec`), IR playbook checklists as workflow prompts, forensic artifact guidance via
  MCP (Volatility-class). Adds nothing to the tool set beyond `ssh_logs` (§5.1).

### 8.4 Agent skills (SKILL.md) — and the skill tool

Distinct from packs (GLOSSARY.md). styx-agent reads the SKILL.md format (compatible with
`~/.agents/skills`):

- **Discovery:** global (`~/.agents/skills`, XDG-equivalents honored) + project
  (`.styx/skills`); project skills shadow global ones on name collision.
- **Invocation:** the user via a `/skills` picker or `/<skill-name>`; the model via a
  dedicated **`skill` tool** (§5.1), exposed only for skills carrying model-invocation
  metadata in their SKILL.md frontmatter.
- **skill tool schema** (strict mode, repair layer applies as to any tool):

  ```json
  {
    "name": "skill",
    "parameters": {
      "type": "object",
      "properties": {
        "skill":     { "type": "string", "description": "Skill name (directory/SKILL.md slug)" },
        "reason":    { "type": "string", "description": "Why this skill fits the current task" },
        "args_json": { "type": "string", "description": "A JSON object string of arguments for the skill's steps ({} for none): strict mode rejects a free-form object, so it is carried as a string, like propose_plan's params_json" }
      },
      "required": ["skill", "reason", "args_json"],
      "additionalProperties": false
    }
  }
  ```

- **Feedback into the loop:** a skill's steps are **workflow prompt content** — on
  invocation the harness loads the skill's SKILL.md body and returns it as the tool result
  (plus any args echoed back), so the model executes the steps with its ordinary tools
  under ordinary policy. A skill is never a code plugin; it cannot grant tools or widen
  policy. Skill-file writes follow normal write/edit rules; project skills allow the agent
  to add skills for a repo.

### 8.5 Presets and packs

Packs **reuse the four built-in presets** (coder, recon, exploit-dev, log-triage); pack
workflow prompts reference which preset to dispatch per phase; presets stay pack-agnostic.

### 8.6 Recommended MCP servers (capability contracts)

styx ships no MCP servers; the spec names concrete recommendations (survey: #14, details in
`docs/research/2026-09-28-security-mcp-servers.md`). Any conformant server works; users pin
their own.

| Pack | Need (capability contract) | Recommended | Alternative |
|---|---|---|---|
| Red team | port scanning / service enumeration (standard scan types, structured output) | `vorota-ai/nmap-mcp` | `PhialsBasement/nmap-mcp-server`; `cyproxio/mcp-for-security` (SQLMap/FFUF/Masscan extras) |
| RE | decompile / xrefs / rename-retype on loaded binaries | `LaurieWired/GhidraMCP` | `cyberkaida/reverse-engineering-assistant` (ReVa) |
| RE (headless, containerized) | project-wide multi-binary analysis without the GUI | `pyghidra-mcp` | — |
| Blue team | memory/forensic artifact analysis (Volatility 3 plugin coverage) | `OMGhozlan/Volatility-MCP-Server` | `Kirandawadi/volatility3-mcp`; `0xhackerfren/Windows-Memory-Forensics-MCP` |
| Blue team (logs) | log triage | — | covered by built-ins (`fs` + `code_exec` + `ssh_logs`); no log MCP recommended |

radare2 MCP servers are thin/experimental — r2 stays a container CLI via `bash`. ghidra /
r2 are user-installed prerequisites (JDK 17 present satisfies Ghidra 11.x; #10).

---

## 9. Terminal UI

Decision #9. Charm v2 stack (Bubble Tea v2 + Lip Gloss v2 + Bubbles).

### 9.1 Layout

**Chat-centric scrolling stream**: model output, tool results, diffs, subagent activity,
prompt cards, and system banners render inline in one stream. A persistent one-line status
bar always shows: operating mode (safe/engagement), active pack, model, isolation state
(container ok / degraded), compaction level, and in-scope targets when engaged, plus
`browser: host` while the host browser is running — a host process rendering hostile page
content is never implied to be anything else (docs/browser-and-proxy.md §3.1). It also
carries `exploit auto` while the engagement's exploitation autonomy level approves in-scope
exploits without a prompt, and nothing at `prompt` — the prompt card is already its signal
(docs/exploitation-phase.md §7).

**Two runners, one bus**: the TUI is one runner over the session event bus; the
non-interactive line printer (`-n`, [`headless-ci.md`](headless-ci.md) §6) is the other.
Neither renders anything the bus did not emit, so a second renderer cannot fork behaviour.

### 9.2 Diffs & plan flow

- Every write/edit renders a syntax-highlighted diff inline with per-diff Accept / Reject
  plus accept-all-rest-of-turn.
- A proposed multi-step plan renders as a **plan block** before execution begins. Approval
  is **turn-scoped pre-authorization**: it authorizes exactly the actions the plan lists
  for that turn (skipping their per-step prompts) — and never overrides hard rules: ROE
  violations and deny-rule matches still hard-deny, out-of-scope network targets still
  prompt, anything not in the approved plan prompts normally. No separate plan mode in v1.

### 9.3 Permission prompts

Inline cards at the point the action occurred: tool name, parameters, risk class
(including ROE-check result), subagent attribution if any, and the session-scoped options
(§6.4). Keyboard-first (y/n/a), mouse-clickable; scrolling context stays visible above.

### 9.4 Slash commands

Core ten: `/help` `/compact` `/clear` `/resume` `/model` `/mode` `/engagement` `/pack`
`/status` `/memory` — plus `/skills` and `/<skill-name>` for agent skills (§8.4), and `/mcp` for the
server panel: transport, status, auth state, tool count, and the *authorize* / *revoke* actions for a
remote server ([`docs/mcp-remote-and-oauth.md`](mcp-remote-and-oauth.md) §13).

### 9.5 Degraded isolation & subagent rendering

- Degraded isolation surfaces three ways: persistent status-bar indicator, one-time
  prominent stream banner (stating what is restricted), audit entry.
- Subagents render as inline collapsible blocks: spinner + live preview line while
  running, expandable to full transcript. Their permission prompts surface in the main
  stream with attribution.

### 9.6 Themes

One polished dark theme + one light variant, auto-selected from terminal background
detection; no user theme config in v1.

---

## 10. Storage: sessions, memory, config

Decision #9; compaction session events from #12.

### 10.1 Sessions

- One **append-only JSONL file per session** under `~/.local/share/styx/sessions/<project>/`
  — messages plus tool calls/results, compaction events, engagement gate activations, and
  subagent runs bracketed by `start`, then `report`, `error`, or `cancel`.
  Crash-safe, inspectable. Nothing renders in the TUI that isn't persisted.
- `/resume` opens a picker over past sessions for the project.
- **Compatibility contract:** session JSONL is same-major compatible — new event types
  additive, readers tolerate unknown keys.

### 10.2 Project memory (STYX.md)

- `STYX.md` at the repo root, auto-loaded into the system prompt (CLAUDE.md-style);
  user- and agent-editable under normal write rules.
- At engagement end, the harness appends a **timestamped, structured engagement-notes
  block** (targets, model-flagged findings, artifacts produced). Never silent, never
  model-invented after the fact.

### 10.3 Config

- YAML throughout: global `~/.config/styx/config.yaml`, per-project overlay
  `.styx/config.yaml`. Project wins on conflict. Consistent with `engagement.yaml`.
- Keys named by decisions: `model` (pinned IDs), permission-rule overrides,
  `compaction.mode` (default `auto`) / `compaction.threshold` (0.85) /
  `compaction.keep_turns` (10), `update_notifier` (default on), and the `mcp.servers[]` entry keys —
  `transport` (`stdio` / `http`, inferred from `command` / `url` when absent), `url`, `auth`
  (`oauth` for an `http` entry whose key is absent, `bearer`, `none`), `token_env`, `client_id`,
  `timeout` (30s), `connect_timeout` (10s), `max_response_bytes` (1 MiB), `max_retries` (3)
  ([`docs/mcp-remote-and-oauth.md`](mcp-remote-and-oauth.md) §2).
- New keys additive; readers tolerate unknown keys (same-major contract).

### 10.4 Skills directories

Global `~/.agents/skills` (XDG-equivalents honored) + project `.styx/skills`; project
shadows global on name collision (§8.4).

### 10.5 Secrets

**Env-only.** `DEEPSEEK_API_KEY` from the environment; never in config files, never in
model context, never persisted by styx. Its absence is not a startup error: the harness
starts degraded and the first prompt that needs the provider fails with a message naming
the missing variable (§1 fail on demand). `EXA_API_KEY`, the web search provider's key, follows the
same rule for the same reason: read once by the search client, never rendered, and absent means the
first `web_search` fails naming the variable rather than startup refusing
([`docs/web-search-and-osint.md`](web-search-and-osint.md) §3).

**One stored credential, and it is not a variable.** A remote MCP server's OAuth grant is the
harness's only persisted secret: `~/.local/share/styx/mcp/<project>/<server>-<hash>/token.json` at
mode `0600`, outside the repository, keyed by server plus endpoint hash so an edited URL never
inherits a grant issued to a different host. It never enters config, the system prompt, a tool
result, a session file, or an audit param; the records carry the grant's issuer, scopes, and expiry
instead ([`docs/mcp-remote-and-oauth.md`](mcp-remote-and-oauth.md) §6). A static bearer token stays
env-only through `token_env`, on the same rule as the keys above.

### 10.6 Engagement state

- One schema-versioned JSON document per engagement, under
  `~/.local/share/styx/engagements/<project>/<engagement>/state.json` — alongside the
  session store and **never inside the repo**, because it holds credentials and loot.
  `<project>` and `<engagement>` are directory components derived the way the session
  store derives its own: the sanitized name plus a short hash of the raw value, so two
  checkouts named alike, or two engagements whose names differ only in characters a file
  name cannot hold, never share a record.
- Writes are atomic (temp file + rename) and single-writer: a pid-checked lockfile guards
  them, a second concurrent session may read, and a write from it fails with a clear
  "locked by session X" error rather than clobbering a forensic record.
- `schema_version` starts at 1; readers tolerate unknown additive keys (the same-major
  contract as session JSONL and config), and an incompatible major refuses loudly, naming
  the file. No automatic migration in v1.
- The store persists until the operator deletes it: deactivation and session end keep it,
  and nothing auto-prunes on engagement expiry.
- Scanner output is evidence and lives in `.styx/out/` at the project root: activation
  creates that directory and additively records `.styx/` in the project's `.gitignore` (a
  project that is neither a repository nor has an ignore file is left alone). The six
  parser tools read artifacts from the session workspace and, beside `state_update`, are
  the only path into the store; the pending-parse watch over that directory is how the
  harness notices a scan nobody parsed (`docs/parser-tool-contracts.md` §3–§4).
- A loaded API document's endpoint inventory is a **derived** artifact under `.styx/out/api/`:
  gitignored with the rest of that directory, rewritten on each load of the same document, and
  outside the pending-parse watch — the watch is for scanner output, and no parser reads a rendering
  of a document the repository already holds
  ([`docs/api-spec-targets.md`](api-spec-targets.md) §4.2).
- Implementation: `internal/engagementstate`; model `docs/engagement-state.md`, rationale
  ADR-0004. Parser framework: `internal/parsers`; contract `docs/parser-tool-contracts.md`,
  rationale ADR-0005.

### 10.7 Browser profile and artifacts

- One **profile per engagement**, outside the repo at
  `~/.local/share/styx/browsers/<project>/<engagement>/`, guarded by the same pid-checked
  lockfile discipline as engagement state (§10.6): cookies and storage are the engagement's
  login, the model never reads their values, and a session without an engagement has no
  directory to scope a profile to, so it gets an ephemeral one deleted at session end.
- Screenshots and downloads are session artifacts — `.styx/out/browser/<session>/` and
  `.styx/out/downloads/<session>/` — and are never returned as bytes. They are evidence, not
  scanner input: no v1 parser maps them onto engagement state, so they carry no pending-parse
  obligation (docs/parser-tool-contracts.md §4, docs/browser-and-proxy.md §3.4).

---

## 11. Testing & evals

Decision #16. CI gate: GitHub Actions, every push/PR to `main`.

### 11.1 Per-commit gate

1. `go vet` + `golangci-lint`.
2. `go test -race ./...` covering:
   - **Policy-engine unit tests** — rule-table matching, JSON-pointer glob semantics,
     per-mode defaults vs project overlay, allow/prompt/deny resolution, ROE hard-deny vs
     out-of-scope prompt distinction.
   - **Engagement-gate refuse-to-start tests** — malformed YAML, unresolvable targets,
     unknown ROE flags, stale `expires`.
   - **Agent-loop integration tests** against the faked model — turn caps (200/40),
     parallel cap (8), 429/5xx backoff, repair-layer bounds (2 repairs → turn abort),
     subagent preset allowlists, compaction triggers (85% + 60% re-arm hysteresis), audit
     JSONL shape + fail-closed on write error.
   - **Parser contract tests** — each of the six formats against a checked-in artifact
     fixture, the strict `{path}` schema, path confinement, a foreign format refused with
     nothing written, a partial parse committed with skipped records reported, and the
     pending-parse obligation surfacing in the digest and clearing on a successful parse
     (`docs/parser-tool-contracts.md`).
   - **Prompt golden snapshots** — byte-exact rendered system prompt per
     (mode × skill pack × engagement-state) combination; guards the byte-stable prefix the
     cache economics and engagement framing depend on; asserts the engagement scope-summary
     injection renders.
3. **Container-egress tests** run in the same gate on `ubuntu-latest` (root VMs with
   Docker): hermetic — the "allowed target" is a self-spun helper listener, the "denied
   target" an unroutable TEST-NET address; no real internet. Tests `t.Skip` gracefully
   when privileges/firewall backend are absent (local macOS runs). The degraded fallback
   (egress proxy) is pure Go: its tests are unconditional, run everywhere.

### 11.2 The model is faked on one seam

- **`ModelClient`** (§3.2) is the only path from the loop to the wire.
- **Layer 1 — fake model:** in-process implementation, per-test scriptable (canned
  responses, fault injection, turn counting). All loop/policy/compaction tests use it; no
  test talks to a live model.
- **Layer 2 — stub server:** in-repo OpenAI-compatible stub (Go `httptest`, runnable
  standalone) speaking real SSE + `tool_calls` + strict-mode behavior, with injected
  faults (429s, malformed tool-call JSON). Covers the openai-go client path and the repair
  layer.
- **Recorded replay is a mode of the stub server** — it serves captured transcripts
  instead of a live model. No third replay mechanism.

### 11.3 Fixtures

- A repo script copies a session JSONL → **scrubs** it (secrets, real engagement targets —
  engagement data never enters the repo) → normalizes into a **versioned transcript
  format** (GLOSSARY.md: transcript fixture).
- Fixtures live in the shared `internal/testdata/transcripts/`; stub-replay and driver
  tests consume the same files.
- No shipped record mode in the harness — capture is "run a session, run the script".

### 11.4 Evals: deferred, seam kept

- **Automated quality evals deferred post-v1** (nondeterministic, costly, flaky in CI).
- Seam kept: prompts and skill-pack content stay **pure data** (§2) so a future eval
  harness slots in without rework.
- v1 ships a **manual pre-release smoke checklist**: one short curated task per pack
  (coding, red team, RE, blue team), run by hand against live DeepSeek before cutting a
  release.

### 11.5 Explicitly outside the v1 bar

Live-model calls anywhere in CI (never); automated quality evals (deferred); fuzzing
(post-v1; first targets: engagement-file parser, rule-table glob matcher, repair-layer
argument validator); TUI end-to-end automation beyond a launch smoke test; coverage gates
(report only); concurrency chaos tests of the firewall layer.

---

## 12. Distribution & updates

Decision #15; release engineering pick from #5.

### 12.1 Install surfaces

| Surface | OS | Status |
|---|---|---|
| Homebrew tap → `brew install mobley-trent/styx/styx` | macOS 13+ | **Blessed** |
| Install script → `~/.local/bin` | Linux | **Blessed** |
| GitHub release archives (per-arch tar.gz, documented verification) | both | works-but-unsupported |
| Manual binary download | both | works-but-unsupported |
| Linuxbrew via the same tap | Linux | works-but-unsupported |
| `go install github.com/mobley-trent/styx-agent@latest` | both | works-but-unsupported |
| Community AUR package | Arch | unsupported third-party |

- The tap repo (`mobley-trent/homebrew-styx`) is created once when the release pipeline
  lands; goreleaser pushes the formula from then on.
- Linux blessed path: `curl -fsSL https://raw.githubusercontent.com/mobley-trent/styx-agent/main/install.sh | sh`
  — picks arch, verifies the checksum, installs to `~/.local/bin`.
- `go install` builds may report `devel` from `debug.ReadBuildInfo`; the update notifier
  is disabled for source builds.

### 12.2 Release verification

- goreleaser publishes SHA256SUMS always, signed with **keyless cosign** (GitHub Actions
  OIDC). The install script verifies checksums automatically; the README documents
  `cosign verify-blob` for the manual path.
- **No macOS notarization in v1** (brew/curl downloads carry no quarantine xattr);
  document the `xattr -d com.apple.quarantine` workaround for browser downloads.

### 12.3 Update channel

- **No self-updater, no auto-update — a standing rule.** `styx update` compares current vs
  latest release and prints the exact upgrade command for the detected install source
  (gh-CLI style).
- TUI update notifier: a single fetch of the GitHub releases-latest endpoint, nothing else
  leaves the machine. Opt out via `update_notifier: false` or `STYX_NO_UPDATE_NOTIFIER=1`.
  Auto-disabled for source builds and **while engagement mode is active**.
- Channels: **stable only** — SemVer git tags → GitHub Release → tap + script updated by
  the same goreleaser pipeline. No nightly/beta/LTS.

---

## 13. Out of scope (v1)

Ruled beyond this destination (map: Out of scope; #2, #15, #16). Each returns only as a
fresh effort if the destination is redrawn:

- **Windows support** — Linux + macOS only in v1.
- **Project scaffolding as a map activity** — the implementation effort's first act (§2 is
  its blueprint).
- **SOC integrations, vector memory, agent swarms** — named at charting; none in v1.
- **Self-updater / auto-update** — standing rule, not a v1 simplification (§12.3).
- **User-space netstack egress (gVisor-style)** — specced as the v1.x hardening path
  (§5.2), not required for v1.
- **Automated quality evals, fuzzing, TUI e2e automation** — post-v1 (§11.4–11.5).
- **macOS notarization, nightly channels** — v1.x+ territory. Additional model providers are
  no longer out of scope: v1.3 declares OpenAI-compatible providers beside DeepSeek
  ([`docs/providers-and-routing.md`](providers-and-routing.md), ADR-0002, ADR-0022).

---

## 14. Decision index

Every spec section traces to one closed wayfinder ticket on
[the map](https://github.com/mobley-trent/styx-agent/issues/1):

| Ticket | Decision |
|---|---|
| #2 | Buildable spec as destination; Go; Linux+macOS; distributable; this repo |
| #3 | DeepSeek v1 provider; pinned IDs; strict mode; repair layer mandatory; censorship posture |
| #4 | Dual-mode safety; engagement file; container isolation; harness-enforced, model untrusted |
| #5 | Stack: no framework, openai-go, Charm v2, official MCP Go SDK, Docker SDK, goreleaser |
| #6 | One loop, subagents-as-tools; built-in tool set; rule table; bounds; presets |
| #7 | engagement.yaml schema; strict gate; DNS pinning; ROE hard denies; audit JSONL fail-closed |
| #8 | Pack anatomy; layered prompts; MCP-first; four pack designs; ssh_logs; detonation gating |
| #9 | Stream + stat                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          