```
             /$$                                                                         /$$
            | $$                                                                        | $$
  /$$$$$$$ /$$$$$$   /$$   /$$ /$$   /$$        /$$$$$$   /$$$$$$   /$$$$$$  /$$$$$$$  /$$$$$$
 /$$_____/|_  $$_/  | $$  | $$|  $$ /$$//$$$$$$|____  $$ /$$__  $$ /$$__  $$| $$__  $$|_  $$_/
|  $$$$$$   | $$    | $$  | $$ \  $$$$/|______/ /$$$$$$$| $$  \ $$| $$$$$$$$| $$  \ $$  | $$
 \____  $$  | $$ /$$| $$  | $$  >$$  $$        /$$__  $$| $$  | $$| $$_____/| $$  | $$  | $$ /$$
 /$$$$$$$/  |  $$$$/|  $$$$$$$ /$$/\  $$      |  $$$$$$$|  $$$$$$$|  $$$$$$$| $$  | $$  |  $$$$/
|_______/    \___/   \____  $$|__/  \__/       \_______/ \____  $$ \_______/|__/  |__/   \___/
                     /$$  | $$                           /$$  \ $$
                    |  $$$$$$/                          |  $$$$$$/
                     \______/                            \______/
```
# styx-agent

`styx` — a terminal agent harness for coding plus red-team, reverse-
engineering, and blue-team work, with harness-enforced dual-mode safety.
The model is untrusted; the Go harness mediates everything: one policy
engine, one agent loop, container-isolated execution.

**Status:** pre-alpha (v0.4.0). The harness runs end to end: one hand-rolled
agent loop with a byte-stable system prompt and bounded turn and
parallel-dispatch caps, and one policy engine as the allow/prompt/deny choke
point, with an audit write on every call. It starts without a reachable model
provider: a missing credential or an unserved model is a recoverable turn
error with a degraded marker in the status bar, and a later prompt retries,
while safety-critical refusals (invalid config, a refused or stale engagement
file) stay fatal at startup. Built-in tools cover file manipulation
(`read_file`, `write_file`, `edit_file`, `glob`, `grep`), container-isolated
exec (`bash`, `code_exec`), network fetch, plan approval, subagent dispatch,
agent skills, engagement state (`state_query`, `state_update` over a
schema-versioned store that lives outside the repo), six scanner parsers that
write what they read through one audited pipeline, the advisory
`attack_path_suggest` / `exploit_plan_suggest`, `api_spec_load`, `web_search`,
the six `browser_*` tools behind the session proxy, and the interception-capture
tools `proxy_history`, `proxy_exchange`, and `proxy_replay`; external
capabilities arrive through the same gate as per-project MCP servers, local or
remote, becoming ordinary audited descriptors regardless of server-side
strictness, and a remote OAuth server gets a grant only through the
operator-only `styx mcp auth <server>` command or the `/mcp` panel. Dual-mode
safety is enforced by the harness: safe mode by default, engagement mode unlocked through
the strict engagement gate (scope pins and rules of engagement, including the
optional `roe.exploitation_autonomy: auto` dial that approves an in-scope
exploit without a prompt); egress is either pinned to scope or visibly degraded
isolation. `providers:` endpoints and the `routing:` map declare each
OpenAI-compatible model provider and the model each role uses, with explicit
routing and never a silent fallback. The same harness runs unattended:
`styx -n <task>` does one turn with no terminal and no operator, so every
prompt becomes a denial, while `--max-budget <usd>` caps model spend,
`--scope-mode diff` narrows a run to the targets a change declares, `--out
<dir>` writes a deterministic findings export (`vulnerabilities.json`, `.csv`,
and SARIF), and `--fail-on <severity>` turns the run into a build verdict over
a five-value exit-code space. `styx view <session>` prints one session offline,
including child runs, and `styx report` renders one engagement as a Markdown
document. The four built-in skill packs (coding,
red team, reverse engineering, blue team) and `SKILL.md` agent skills extend the
workflow surface. The streaming TUI renders inline diffs with per-diff
accept/reject and accept-all-rest-of-turn, keyboard-first permission cards,
plan approval, a status bar, dark/light themes, slash commands, and cost
tracking, and it opens the initial transcript with a theme-tinted STYX AGENT
wordmark stamped with the running version (skipped on terminals narrower than
96 columns); sessions persist as append-only JSONL with `/resume`, context
compaction, and `STYX.md` project memory. See
[docs/spec.md](docs/spec.md) for the buildable spec and [GLOSSARY.md](GLOSSARY.md)
for the domain glossary.

## Build

Requires Go 1.26+ (Charm's Bubble Tea v2 requires it).

```sh
make check              # the full CI gate: build, vet, lint, test
make build              # build the styx binary
./styx --help           # usage
DEEPSEEK_API_KEY=... ./styx   # run in a repo (safe mode by default)
./styx -n "triage the working tree"   # one turn, answer on stdout: the CI path
```

Secrets are environment-only: `DEEPSEEK_API_KEY` is read from the environment
and never written to disk or into model context. `EXA_API_KEY` works the same
way and is optional: it is the search provider's key, and `web_search` returns
a tool error naming the variable until you export it. `styx --engagement <file>`
activates engagement mode through the engagement gate; without it, safe mode
is the default.

Exec runs in the pinned offensive sandbox image
(`ghcr.io/mobley-trent/styx-sandbox`, in [`docs/sandbox-image.md`](docs/sandbox-image.md)):
the first command pulls it once, and its signature is verified against the
workflow identity compiled into the binary before it is pulled. `styx --version`
prints the pinned digest; `container.image` may pin another digest, which runs
only under `--allow-unverified-image` (one prompt, one audit entry).

## MCP servers

MCP servers are configured per project in `.styx/config.yaml`. Their tools
register as `mcp__<server>__<tool>` and pass the same policy gate as built-in
tools. One list carries both kinds of server, and the transport follows from the
keys an entry declares: `command` means a local server over stdio, `url` means a
remote server over streamable HTTP.

```yaml
mcp:
  servers:
    # Local: launched as a subprocess over stdio.
    - name: ghidra
      command: ghidra-mcp
      args: ["--headless"]

    # Remote. The auth mode defaults to oauth.
    - name: vendor
      url: https://mcp.vendor.example/mcp

    # Remote with a static token: config names the variable, never the token.
    - name: fleet
      url: https://mcp.fleet.example/mcp
      auth: bearer
      token_env: FLEET_MCP_TOKEN

    # Remote, no credential.
    - name: internal
      url: https://mcp.internal.example/mcp
      auth: none
```

Remote keys and their defaults:

| Key | Default | Notes |
|---|---|---|
| `url` | — | `https://`, or `http://` for a loopback host only. |
| `auth` | `oauth` | `oauth`, `bearer`, or `none`. |
| `token_env` | — | Name of the environment variable that holds the token. Required with `auth: bearer`. |
| `client_id` | — | Preregistered OAuth client id, for a server that refuses dynamic registration. |
| `timeout` | `30s` | One request, discovery included. |
| `connect_timeout` | `10s` | Dial, TLS, and initialize. |
| `max_response_bytes` | `1 MiB` | Caps one response body and one SSE event. |
| `max_retries` | `3` | Retry count for a failed request. |

Validation refuses a key that would otherwise be silently ignored: `command`
together with `url`, `args` or `env` on a remote entry, `token_env` without
`auth: bearer`, `client_id` without `auth: oauth`, `sse`, a non-loopback
`http://` URL, and a limit that is not a positive number.

Each server reports a state in the stream and the status line: `connecting`,
`ready`, `auth_required`, `auth_failed`, `failed`, `closed`. The servers connect
before the TUI attaches, and those first transitions are replayed into the
stream, so the start of the session shows them too. `auth_required`
means the server answered HTTP 401 or 403. styx does not start an authorization
flow by itself: the state stays until a grant exists, and a call to that server
returns a tool error with the same reason. `auth_failed` means styx could not
assemble the credential, usually a `token_env` that names an unset variable.
Neither state stops the session. An OAuth server gets a grant only through the
operator action `styx mcp auth <server>` before the session, or the `/mcp`
panel inside it; `styx mcp auth` with no server lists every configured server's
transport, status, auth state, issuer, scopes, expiry, and token path, and
`--revoke` deletes a stored grant. Grants live under
`~/.local/share/styx/mcp/<project>/<server>/`, and token values never appear in
the UI, lifecycle detail, audit trail, or tool results.

A response larger than `max_response_bytes` cannot be read, so the tool result
names the server, the key, the limit it hit, and the fix, instead of failing with
a decode error. The notification stream that carries tool-list changes is not
cut, because it lasts as long as the session, but one event on it is bounded by
the same limit. The design and the security rules behind all of this are in
[docs/mcp-remote-and-oauth.md](docs/mcp-remote-and-oauth.md).

## Layout

The package layout and per-package boundary rules are specified in
[docs/spec.md §2](docs/spec.md) and documented in each package's doc
comment. Headlines:

- `cmd/styx` — the CLI entry point (`styx`)
- `internal/app` — startup wiring: config load, engagement gate, TUI boot
- `internal/agent` — the single hand-rolled agent loop (`internal/agent/subagent` holds the dispatch engine)
- `internal/model` — the single wire seam to the provider (`internal/model/repair` validates tool-call arguments)
- `internal/policy` — the pure policy engine, the safety choke point
- `internal/diff` — the pure line diff behind write/edit review
- `internal/engagement` — engagement file load/validate, scope pins, DNS pinning
- `internal/engagementstate` — the schema-versioned engagement-state store and its prompt digest
- `internal/parsers` — the six scanner parsers over one audited, atomic write pipeline
- `internal/attackpath` — the pure cost model: attack paths and the exploitation ranking
- `internal/findingsexport` — the deterministic findings export (JSON/CSV/SARIF)
- `internal/sandbox` — the pinned, signature-verified sandbox image and its trust cache
- `internal/containerlayer` — the only package touching the host network stack
- `internal/browser` — the pinned Chromium driver behind the session proxy
- `internal/mcpclient` — MCP servers over stdio and streamable HTTP: discovery, calls, lifecycle
- `internal/mcpauth` — operator-only MCP OAuth grants, refresh, and revocation
- `internal/budget` — the pure `--max-budget` spend check
- `internal/diffscope` — the pure `--scope-mode diff` target narrowing
- `internal/transcript` — the shared transcript renderer behind the TUI and `styx view`
- `internal/tui` — the Bubble Tea program: stream, status bar, prompt cards, blocks
- `internal/sessions` — append-only session JSONL store and resume
- `internal/memory` — `STYX.md` project memory
- `internal/skills` — `SKILL.md` discovery across global and project roots
- `internal/skillpacks` — the four built-in packs: prompt sections, allowlist deltas
- `internal/config` — global + project YAML merge, env secrets, defaults
- `internal/audit` — the fail-closed session audit JSONL writer
- `internal/update` — release-latest check and per-source upgrade hint

Storage: per-session JSONL under `~/.local/share/styx/sessions/<project>/`, the
audit trail (`styx-audit-<timestamp>.jsonl`) in the project directory, project
memory in `STYX.md`, and — never in the repo — engagement state under
`$XDG_DATA_HOME/styx/engagements/<project>/<engagement>/state.json`, plus the
verified-image trust cache under `$XDG_DATA_HOME/styx/sandbox/`. Raw scanner
artifacts live in the gitignored `.styx/out/`, where the parser tools read them.

## Install

Blessed surfaces ([docs/spec.md §12](docs/spec.md)):

- **macOS 13+ — Homebrew tap:**
  ```sh
  brew install mobley-trent/styx/styx
  ```
- **Linux — install script** (picks the architecture, verifies the archive
  against the published `SHA256SUMS`, installs to `~/.local/bin`):
  ```sh
  curl -fsSL https://raw.githubusercontent.com/mobley-trent/styx-agent/main/install.sh | sh
  ```

Release archives carry `SHA256SUMS` signed with **keyless cosign** (`cosign
sign-blob`, GitHub Actions OIDC). The install script verifies the checksum
automatically; for a manual download, verify the signature first:

```sh
cosign verify-blob \
  --certificate SHA256SUMS.pem \
  --signature SHA256SUMS.sig \
  --certificate-identity-regexp '^https://github.com/mobley-trent/styx-agent/.github/workflows/release.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum -c SHA256SUMS
```

`go install github.com/mobley-trent/styx-agent/cmd/styx@latest`, Linuxbrew, and
unpacking a release archive by hand all work but are unsupported.

## Updates

**There is no self-updater, ever** — a security harness never rewrites its own
binary mid-flight.

```sh
styx update   # prints the latest release and your detected install source
```

The TUI update notifier makes a **single** request to the GitHub
releases-latest endpoint per session and prints a one-line notice when a newer
stable release exists. It never installs anything. Opt out with
`update_notifier: false` in config or `STYX_NO_UPDATE_NOTIFIER=1` in the
environment; it is disabled automatically for source builds and while
engagement mode is active.

## Changelog & releasing

User-visible changes are recorded in [CHANGELOG.md](CHANGELOG.md). The release
process — `make release VERSION=vX.Y.Z`, which tags and publishes through the
release workflow — is documented in [RELEASING.md](RELEASING.md). The GitHub
Release body is taken from the changelog section for the tag.

## Compatibility

- **Sessions and config are same-major compatible.** Session JSONL and YAML
  config are read with unknown kinds/keys tolerated; new fields are additive.
  Upgrading within a major version never strands history or refuses an old
  config.
- **The engagement file is versioned** with `apiVersion: styx.engagement/v1`,
  validated at the engagement gate; an unknown version refuses to start rather
  than run with an ambiguous scope.
- Channels are **stable SemVer tags only** — no nightly or beta builds.

## License

Apache-2.0. See [LICENSE](LICENSE).
