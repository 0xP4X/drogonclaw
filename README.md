# DrogonClaw

DrogonClaw is a web application security assessment tool written in Rust. It has two layers:

- **A deterministic engine** runs concurrent checks (ports, headers, exposed files, crawling, injection tests, access comparison) and records a finding only when a stored response proves it.
- **A model-driven agent** chooses the next step with a language model, using the engine's tools plus an optional sandbox, intercepting proxy, headless browser, skill library, web search, and parallel child agents. The model cannot record a finding by itself: a finding is accepted only when its quoted text appears in evidence the engine stored.

Every finding carries the request, the response status and the excerpt that proved it. Reports include CVSS 3.1 scores. `drogonclaw runs verify` replays stored findings to check that they still reproduce.

DrogonClaw is for authorized testing. Non-local targets need `--authorized`, and every request and shell command is checked against the scope you set.

## Build and test

```bash
cargo build --workspace --release      # binary: target/release/drogonclaw
cargo test --workspace
```

The tests start local fixture servers. They need no internet, no model, and no API key. The browser and Docker tests are skipped when Chromium or Docker is not available.

## Quick start

```bash
drogonclaw pentest http://127.0.0.1:3000/ --ports 3000          # engine scan
drogonclaw runs show 1                                           # stored run
drogonclaw runs verify 1                                         # replay each finding
drogonclaw scope check --scope app.example.com https://app.example.com/
```

Run `drogonclaw` with no arguments to open the console (`/setup` on first run, `/scan`, `/key`, `/model`, `/help`).

## Engine scans

```bash
drogonclaw pentest https://app.example.com/ --authorized --scope app.example.com
drogonclaw pentest http://127.0.0.1:8080/ --json --no-record
```

| Option | Meaning |
|---|---|
| `--scope` | Comma-separated hosts, `*.domain`, IPs or CIDRs. Default: the target host. Loopback is always in scope. |
| `--ports` | Ports to connect to, such as `80,443,8000-8100`, or `none`. Default: the target's own port. |
| `--max-requests` | Hard cap on requests across all agents. |
| `--concurrency`, `--per-host`, `--timeout` | Limits on parallel requests, per host, and per request in seconds. |
| `--max-pages`, `--max-depth` | Crawl limits. |
| `--inject-agents` | Number of parallel injection agents. |
| `--login-url`, `--login-user`, `--login-user-field`, `--login-pass-field`, `--login-form`, `--token-pointer` | Authenticated scan. The password is read only from `DROGONCLAW_PASSWORD`. |
| `--auth-header`, `--auth-cookie` | Supply credentials directly. Values are visible in the process list. |
| `--json`, `--no-record` | JSON output; skip saving the run. |

The engine's checks, and the evidence each one needs before it reports a finding:

| Agent | Checks | Proof required |
|---|---|---|
| `ports` | TCP connect scan of the listed ports | connection accepted |
| `headers` | HSTS, CSP, clickjacking, nosniff, version banners, cookie flags, CORS (reflected origin, credentials, wildcard), HTTP TRACE | the header's absence or value in the response |
| `discover` | Wordlist paths: `.git/config`, `.env`, directory listings, actuator, phpinfo, server-status, metrics, API specs | a content signature that a soft-404 baseline does not produce |
| `crawl` | Links, forms, API paths in JavaScript, secrets (masked), source maps, external redirect destinations | the matched text, masked where it is a secret |
| `auth` | Login as the operator's account (stops if it fails) | HTTP success and a token or session |
| `access` | Authenticated GET endpoints requested again without credentials | identical JSON response without credentials (Medium for sensitive names, Info otherwise) |
| `inject-N` | Reflection, error-based SQL injection, blind SQL injection, open redirect (with allowlist bypass), path traversal, template injection, stack traces, JSON login SQL injection and authentication bypass | the specific response change each check describes; a control request must not show it |

Findings that describe one root cause are merged in reports: SQL checks on one parameter count as one weakness, and header checks are merged per host. The run history keeps every raw finding.

## Model-driven agent

```bash
export NVIDIA_API_KEY='...'          # or OPENAI_API_KEY / ANTHROPIC_API_KEY; ollama needs no key
drogonclaw agent "Assess the product search for SQL injection, then finish." \
  --target http://127.0.0.1:3000/ --provider nvidia --model <model-id> --max-steps 12
```

- **Providers.** `ollama` (default, local), `nvidia` (OpenAI-compatible), `openai`, `anthropic`. Keys come from the environment or the console's `/key` command.
- **Tools.** The model can call: `http`, `probe`, `crawl`, `test`, `headers`, `port`, `finding`, `candidate`, `threat_model`, `unknown`, `resolve`, `skill`, `parallel`, `browser`, `web_search`, `proxy_list`, `proxy_view`, `proxy_replay`, `read_file`, `list_dir`, `write_file`, `shell`, `ask_user`, `finish`. Each tool's arguments are checked against a schema before it runs.
- **Evidence.** Each response gets an id such as `E3`. A `finding` must quote text from that evidence, and it must include `counterevidence` and a `confidence`.
- **Limits.** `--max-steps`, the request budget, a repeat guard, a no-progress stop (four steps in a row that add nothing), and the scope check on every request.
- **Skills.** Workflow files in `./skills` (or `--skills DIR`). The library has 34 checklists for web vulnerability classes, API and authorization checks, business logic and race conditions.
- **Parallel children.** `parallel` runs up to four child agents at once. They share the request budget. Children cannot start children, use the shell, or ask you questions.

### Workspace, shell and sandbox

```bash
drogonclaw agent "..." --target http://127.0.0.1:3000/ --workspace ./work --sandbox --sandbox-network host
```

- `--workspace DIR` lets the agent list, read and write files in that folder, and run shell commands there. Each command and write needs your approval (`[y/N]`), and each request is labelled by risk (`deletes_data`, `changes_target`, `disrupts_service`, `review`).
- `--sandbox [IMAGE]` runs shell commands in a Docker container. The default image, `drogonclaw/scanners:latest`, is built from `containers/scanners/Dockerfile` (nmap, sqlmap, ffuf, curl, jq, netcat, dig, Python with requests). The container sees only the workspace, runs with all capabilities dropped and a read-only root, and runs as the workspace owner.
- `--sandbox-network` chooses the network:
  - `none` (default): no network.
  - `host`: the host's network. The container can reach every service on this machine, and the scope check covers only the command text.
  - `scoped`: an outbound allowlist enforced by iptables. The target's host and port are always allowed. `--sandbox-allow host[:port]` adds more; wildcards are refused. The firewall is set up as root, then the command runs as the workspace owner with no firewall rights. Local targets are reached through the Docker bridge gateway, which the container sees as `$DC_HOST`.
- `--sandbox-cap NET_RAW` grants a capability, for example for nmap SYN scans.
- `--host-shell` runs commands directly on this machine. Use it only if you accept that.
- `--judge` lets the model pre-review commands the rules do not classify. A command the judge marks safe runs without asking; the judge can never approve a write or a command in a risky category. Capped at 20 reviews per run.

### Intercepting proxy

`--proxy` (needs `--workspace`, or `--browser`) starts a local proxy on 127.0.0.1. Shell commands receive `HTTP_PROXY` and `HTTPS_PROXY`.
- Plain HTTP is forwarded through the scope check and the request budget, and recorded in full. `Authorization`, cookie and `Set-Cookie` values are redacted.
- HTTPS uses CONNECT. The tunnel's contents are not decrypted, so only the host and the fact of the tunnel are recorded.
- The agent can `proxy_list` recent traffic, `proxy_view` one response (which becomes evidence it can quote), and `proxy_replay` a request through the same checks.
- Scoped sandbox containers cannot reach the proxy. Use `--sandbox-network host` for it.

### Browser

`--browser` lets the agent render pages in headless Chromium (`--browser-binary`, default `chromium`), so JavaScript runs. The browser's traffic goes through the proxy, so every request a page makes is scope-checked, including loopback requests. The rendered DOM becomes evidence. The browser cannot click, type or submit forms yet.

### Web search

`--search-url http://host:port/search` gives the agent a `web_search` tool that queries a SearXNG endpoint with JSON output. DrogonClaw has no default search provider, so queries go only to the endpoint you name. Queries that name the target are refused, and each run may make 10 searches. Search results are observations, not evidence.

## Verifying stored findings

```bash
drogonclaw runs verify 1 [--authorized]
```

Each stored finding is replayed through the scope check and the budget. The verdicts:

- **REPRODUCED.** The status matches and the evidence text, or the header, is still there.
- **CHANGED.** The status differs now.
- **NOT FOUND.** The status matches but the evidence text is gone.
- **UNVERIFIABLE.** The replay cannot prove the finding, with the reason: POST bodies are not stored, the excerpt is masked (email or secret), the evidence compares two requests, or the header check is not supported yet.
- **ERROR.** The request failed.

Replay also checks open ports by TCP connect and the supported header findings (CSP, HSTS, nosniff, clickjacking, CORS wildcard).

## Reports, history and storage

- `drogonclaw solve URL` writes Markdown and JSON reports to `--report-dir`.
- The agent's reports list verified findings with CVSS scores, merged root causes, the counterevidence and confidence recorded for each finding, the candidate hypotheses and their outcomes, the threat model, and the coverage log.
- Runs are stored in `~/.drogonclaw-rs/runs.db` (override with `--db` or `DROGONCLAW_RS_DB`). `--no-record` skips storage. The store refuses databases from a newer schema version.
- The console keeps its settings in `config.json` beside the database. Passwords are never saved; keys are saved only with owner-only file permissions.

## Benchmark

```bash
drogonclaw bench bench/juice-shop.json --strict
```

Runs the engine (no model, no API cost) against a target and scores recall against labelled findings, forbidden findings, unlabelled findings, requests and time. `bench/juice-shop.json` labels 11 findings checked by hand against the local Juice Shop. The benchmark guards against regressions on those findings. It does not measure coverage of everything Juice Shop contains, and it does not measure the model agent.

## Console

`drogonclaw` (or `drogonclaw tui`) opens the console: a transcript, a prompt box, slash commands, a live panel for scans and agent runs, and saved preferences. Esc stops a running scan or agent. Ctrl+C clears the prompt; twice on an empty prompt exits.

## Security notes

- Scope is checked before every request and every shell command. Out-of-scope hosts named in commands are refused before anyone is asked.
- Passwords and tokens are read from the environment, redacted in previews and reports, and never written to a run record.
- Email addresses in evidence are masked. Secrets are shown only as a short prefix.
- Shell commands and file writes need approval unless an allowlist entry matches.

## Known limits

- The model agent has not been measured against a benchmark yet; its results depend on the model you choose.
- The engine does not test stored or DOM-based XSS by execution, SSRF, command injection, XML external entities, GraphQL, authorization across roles, or race conditions. The skills describe how the agent can test these, but the engine has no automated checks for them.
- No network infrastructure, cloud, mobile or Active Directory testing.
- HTTPS traffic through the proxy is not decrypted.
- The browser cannot click or type.

See [`docs/PENTEST_ROADMAP.md`](docs/PENTEST_ROADMAP.md) for the plan, and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for how the crates fit together.
