# DrogonClaw architecture

DrogonClaw is a Cargo workspace. Each crate has one job, and the layers depend only downward.

```
dc-cli  ─────────►  dc-tui            console (ratatui)
   │
   ├──────────────► dc-agent          model-driven agent: tools, evidence, sandbox, proxy, browser
   │                   │
   ├──────────────► dc-engine         deterministic checks, HTTP layer, proxy server, verification
   │                   │
   ├──────────────► dc-store          run history (SQLite)
   │
   ├──────────────► dc-llm            model providers and tool-calling protocol
   │
   └──────────────► dc-scope          host, wildcard, IP and CIDR scope rules
```

## Crates

| Crate | Responsibility | Key modules |
|---|---|---|
| `dc-scope` | Scope rules and command target extraction. Refuses out-of-scope hosts named in commands. | `lib.rs` |
| `dc-engine` | Deterministic checks, the HTTP layer with scope and budget guards, the scheduler, report types, CVSS scoring, root-cause merging, the recording proxy, and replay verification. | `net.rs` (HTTP with guards), `run.rs` (phases), `ports.rs`, `headers.rs`, `discover.rs`, `crawl.rs`, `inject.rs`, `access.rs`, `auth.rs`, `checks.rs` (secrets, masking), `cvss.rs`, `dedup.rs`, `proxy.rs`, `verify.rs`, `model.rs` |
| `dc-llm` | Chat providers (Ollama, OpenAI-compatible, Anthropic), structured tool calls, tolerant JSON extraction. | `lib.rs` |
| `dc-agent` | The model-driven loop, tool registry, evidence ledger, sandbox runner, workspace tools, browser, search, skills, policy and approvals, reports. | `agent.rs` (loop), `tools.rs` (engine tools), `registry.rs` (schemas), `workspace.rs`, `sandbox.rs`, `browser.rs`, `search.rs`, `policy.rs`, `evidence.rs`, `flags.rs`, `skills.rs`, `report.rs`, `actions.rs`, `model.rs` |
| `dc-store` | Run and finding history in SQLite. Refuses databases with a newer schema version. | `lib.rs` |
| `dc-tui` | The console: transcript, prompt, slash commands, live panel, saved preferences. | `app.rs`, `commands.rs`, `config.rs`, `ui.rs`, `lib.rs` |
| `dc-cli` | The `drogonclaw` binary: `pentest`, `agent`, `solve`, `runs`, `scope`, `bench`, `agents`, and the console. | `main.rs`, `bench.rs` |

## Engine: phases and agents

`dc-engine::run` runs the scan in phases. Phases run in order because each needs the previous phase's output. Agents inside a phase run concurrently.

1. **Recon.** `ports`, `headers`, and `discover` run together. `discover` also returns seed URLs from robots.txt and sitemap.xml.
2. **Crawl.** One agent follows same-origin links from the seeds in waves, bounded by `max_pages` and `max_depth`. It records forms, API paths in JavaScript, secrets, source maps, and external destinations.
3. **Auth** (authenticated scans only). Logs in and stores the session in the shared HTTP layer. Stops the run if the login fails.
4. **Inject.** Endpoints with parameters, and every login endpoint, are split across `inject_agents`. Each runs its checks concurrently.
5. **Access** (authenticated scans only). Repeats authenticated GET requests without credentials and compares the bodies.

Every request passes through `net::Web`:
- the scope check, before anything is sent;
- one atomic budget shared by all agents;
- a per-host semaphore;
- a session (cookies and headers) shared by all agents in the run;
- a 512 KiB body cap and per-request timeouts.

A check emits a finding only when its proof holds. The proofs are listed in the README, and each finding stores the request line, the status and the excerpt.

## Agent: the loop

`dc-agent::agent::run` is a ReAct-style loop:

1. Build the request from the message history. Older steps are folded into one-line digests that keep their evidence ids (`fold` and `context_view`).
2. Ask the model for one action. Providers that support tools receive the tool schemas, and their structured calls are turned into the same JSON action the text path uses. Ollama and plain replies go through `actions::parse`.
3. Validate the arguments against the registry (`registry::check_args`). A bad call is reported back as an observation, not run.
4. Dispatch:
   - `parallel` runs child loops (`run_inner` with `depth + 1`, boxed for recursion). Children get the engine tools only, cannot start children, and cannot ask the operator.
   - `candidate`, `threat_model`, `unknown`, `resolve`, `skill`, `finish` update the run's own state.
   - Shell and file tools (`local_tool`) go through the approval gate.
   - Engine tools (`tools::dispatch`) use `State`, which holds the web client, the evidence ledger, the findings, the coverage log, and the proxy recorder.
5. Record evidence: every response becomes an entry `E<n>` in the ledger. A `finding` must quote text from one entry.
6. Stop when the model calls `finish` (refused while questions or candidates are open), the step budget runs out, the request budget runs out, the same call repeats three times in a row, or four steps in a row add nothing.

## Evidence and findings

- **Ledger.** Entries keep the request line, status and body, capped per entry and in total.
- **Finding acceptance.** `tools::finding` requires an evidence id, a quote that appears in that entry (or its request line), a `counterevidence` of at least 10 characters, and a `confidence`. Otherwise the finding is rejected and the reason is returned to the model.
- **Engine findings** from `test`, `headers` and `crawl` are accepted by the engine and need no quote from the model.
- **Reports** group findings by root cause (`dedup.rs`), score each with CVSS 3.1 (`cvss.rs`), and list the candidates, coverage, threat model and counterevidence.

## Sandbox, proxy and browser

- **Sandbox** (`sandbox.rs`). `docker run` with no host mounts except the workspace, all capabilities dropped, a read-only root, a tmpfs `/tmp`, memory and PID limits, and `no-new-privileges`. The container runs as the workspace owner. In `scoped` mode, the container starts as root only to set an iptables policy, then `setpriv` drops to the owner before the command runs.
- **Proxy** (`dc-engine/src/proxy.rs`). A local forward proxy on 127.0.0.1. Plain HTTP is forwarded through `Web` (scope, budget and session), and CONNECT tunnels are relayed without decryption. Every exchange is recorded with secrets redacted.
- **Browser** (`browser.rs`). Runs headless Chromium with a temporary profile and `--proxy-bypass-list=<-loopback>`, so loopback traffic also passes the proxy. The engine fetches the page first for its status, then Chromium renders it.

## Verification

`dc-engine::verify` replays a stored claim (check, request line, status, excerpt) through `Web`. Replay matches the body or the named header, checks open ports by TCP connect, and returns one of: reproduced, changed, not found, unverifiable (with the reason), or error. `drogonclaw runs verify` applies it to a stored run.

## Storage and configuration

- `dc-store` keeps runs and findings in SQLite, with the full report JSON per run. Schema version 2. A newer schema is refused.
- Default database: `~/.drogonclaw-rs/runs.db`. Override with `--db` or `DROGONCLAW_RS_DB`.
- The console's settings live in `config.json` beside the database. Keys are stored only with owner-only permissions. Passwords are never saved.

## Testing

- Unit tests live beside the code. Integration tests are in `crates/*/tests/`. They run against local fixture servers.
- `crates/dc-agent/tests/agent.rs`: the loop, findings, evidence, flags, parallel children, proxy and shell.
- `crates/dc-agent/tests/browser.rs`, `search.rs`, `judge.rs`: the optional tools, with Chromium tests skipped when it is absent.
- `crates/dc-engine/tests/engine.rs`: the engine's checks.
- Docker-backed tests (`sandbox.rs`) are skipped when the scanner image is absent.

See [`CONTRIBUTING.md`](../CONTRIBUTING.md) for the development rules.
