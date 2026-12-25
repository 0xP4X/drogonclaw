# DrogonClaw

<div align="center">
  <img src="assets/logo.png" alt="DrogonClaw Logo" width="300" />
</div>

<div align="center">

[![CI](https://github.com/0xP4X/drogonclaw/actions/workflows/ci.yml/badge.svg)](https://github.com/0xP4X/drogonclaw/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/drogonclaw?logo=npm&logoColor=white)](https://www.npmjs.com/package/drogonclaw)
[![License](https://img.shields.io/badge/license-AGPL%20v3-000000?logo=gnu&logoColor=white)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024%20edition-000000?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Platform](https://img.shields.io/badge/platform-Linux%20only-important)](docs/ARCHITECTURE.md)
[![Docker](https://img.shields.io/badge/sandbox-Docker-2496ED?logo=docker&logoColor=white)](containers/scanners/Dockerfile)
[![Security](https://img.shields.io/badge/security-policy-0f766e)](SECURITY.md)

</div>

> **Web Application Security Assessment in Rust: a deterministic engine and a model-driven agent**

DrogonClaw checks web applications for weaknesses. Its engine runs concurrent checks and records a finding only when a stored response proves it. Its agent uses a language model to choose the next step, with the engine's tools, an optional Docker sandbox, an intercepting proxy, a headless browser, a skill library, web search and parallel child agents. The model cannot record a finding on its own: a finding is accepted only when the quoted text appears in evidence the engine stored.

[Quick Start](#quick-start) | [Capabilities](#capabilities) | [Architecture](#architecture) | [Commands](#commands) | [Development](#development) | [Documentation](#documentation) | [Roadmap](docs/PENTEST_ROADMAP.md)

---

## Warning

> [!WARNING]
> **Linux Only, Authorized Testing Only**
> DrogonClaw is built for Linux (Kali, Ubuntu, Debian). Its sandbox and scoped networking use Linux namespaces and iptables. **Never** use it against systems without explicit written authorization. Non-local targets need `--authorized`, and every request and shell command is checked against the scope you set.

---

## Capabilities

### Engine (deterministic)
- **Concurrent checks** for ports, security headers and cookies, exposed files and directories (with a soft-404 baseline), crawling (links, forms, API paths in JavaScript, secrets, source maps), and injection (reflection, error-based and blind SQL injection, open redirect with allowlist bypass, path traversal, template injection, stack traces, JSON login SQL injection and authentication bypass).
- **Evidence for every finding.** The request line, the status and the excerpt are stored. A control request guards the injection checks.
- **Authenticated scans** with a login that fails closed, and an access check that compares authenticated responses with anonymous ones.
- **Scope and budget** on every request: scope rules for hosts, wildcards, IPs and CIDRs, one request budget shared by all agents, per-host limits and body caps.
- **CVSS 3.1 base scores** on reported findings, and **root-cause merging** in reports, so one weakness is not counted several times.
- **Replay verification** (`drogonclaw runs verify`) replays stored findings and reports whether each still reproduces.
- **Recording proxy** that forwards plain HTTP through the scope check and the budget, and tunnels HTTPS without decrypting it.

### Agent (model-driven)
- **ReAct loop** with providers for Ollama, NVIDIA, OpenAI and Anthropic. Providers that support it receive structured tool calls, and every tool's arguments are checked against a schema before it runs.
- **Evidence ledger and counterevidence.** A finding must quote stored evidence and state the strongest case against it, with a confidence level.
- **Hypotheses and coverage.** The agent opens candidates and closes each as confirmed, ruled out or proof gap. Every check it runs is logged, so the report shows what was not tested.
- **Parallel child agents.** Up to four children run at once on separate objectives, sharing the request budget.
- **Sandboxed shell.** Commands run in a Docker container with no host mounts, all capabilities dropped and a read-only root. The scanner image carries nmap, sqlmap, ffuf and common utilities. Networking is `none`, `host`, or `scoped` (an iptables allowlist with a privilege drop).
- **Approval gate.** Shell commands and file writes need your approval, each labelled with a risk category. An optional model judge can approve commands the rules do not classify, but never a write or a risky command.
- **Intercepting proxy tools.** The agent can list, view and replay traffic that its shell commands sent through the proxy.
- **Headless browser** (Chromium) that renders pages with their JavaScript, through the proxy, so the scope check covers every request a page makes.
- **Web search** through a SearXNG endpoint you choose. There is no default provider.
- **34 skills** in `skills/`: checklists for web vulnerability classes, API and authorization checks, business logic and race conditions.

### Reports and history
- Markdown and JSON reports with verified findings, CVSS scores, the counterevidence and confidence recorded for each finding, candidate hypotheses, threat model and coverage.
- Run history in SQLite (`~/.drogonclaw-rs/runs.db`). The store refuses databases from a newer schema.

---

## Quick Start

### Requirements

- Linux x64
- Rust `1.85` or newer, to build from source (the workspace uses edition 2024)
- Docker, for sandboxed shell commands
- Chromium or Google Chrome, for the browser tool (optional)

### Install

**From npm** (Linux x64 prebuilt binary, no Rust needed):

```bash
npm install -g drogonclaw
drogonclaw --version
```

**From source:**

```bash
git clone https://github.com/0xP4X/drogonclaw.git
cd drogonclaw
cargo build --release -p dc-cli
./target/release/drogonclaw --version
```

Optional sandbox image, used by `--sandbox`:

```bash
docker build -t drogonclaw/scanners:latest containers/scanners
```

### First run

```bash
drogonclaw                                                    # open the console; /setup on first run
drogonclaw pentest http://127.0.0.1:3000/ --ports 3000        # engine scan of a local target
drogonclaw runs show 1                                        # view a stored run
drogonclaw runs verify 1                                      # replay each finding
```

### Configure

The console's `/setup` asks for the default target, ports, an optional login and the theme. Provider keys are stored with `/key`, in `config.json` beside the run database, readable only by you. Passwords are never saved. For headless runs, keys can come from the environment (`NVIDIA_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`), and the login password from `DROGONCLAW_PASSWORD`.

---

## Supported Providers

| Provider | Flag value | Notes |
| --- | --- | --- |
| Ollama | `ollama` (default) | Local, no key. Default model `phi3:mini`; small models are weak at tool use. |
| NVIDIA NIM | `nvidia` | OpenAI-compatible API at `integrate.api.nvidia.com`. Default 3000 output tokens, since reasoning models need room. |
| OpenAI | `openai` | Chat Completions API with JSON-mode or tool calls. |
| Anthropic | `anthropic` | Messages API with tool use. |

Provider keys are read from the environment or the stored config. They are never sent anywhere except the provider's own endpoint.

---

## Architecture

```mermaid
flowchart TD
    subgraph UI ["Interfaces"]
        CLI["drogonclaw CLI"]
        TUI["Console (dc-tui)"]
    end

    subgraph Agent ["Agent (dc-agent)"]
        Loop["ReAct loop"]
        Tools["Tool registry and evidence ledger"]
        Gate["Approval gate and judge"]
        Sandbox["Docker sandbox"]
        Browser["Headless browser"]
        Skills["Skills"]
    end

    subgraph Engine ["Engine (dc-engine)"]
        Run["Phased scheduler"]
        Checks["Checks: ports, headers, discover, crawl, inject, access"]
        Web["HTTP layer: scope, budget, session"]
        Proxy["Recording proxy"]
        Verify["Replay verification"]
    end

    Store[("Run store (dc-store)")]
    Model["Language model (dc-llm)"]
    Target((("Target")))

    CLI --> Run
    CLI --> Loop
    TUI --> Run
    TUI --> Loop
    Loop <--> Model
    Loop --> Tools
    Tools --> Gate
    Gate --> Sandbox
    Tools --> Browser
    Tools --> Skills
    Tools --> Checks
    Run --> Checks
    Checks --> Web
    Browser --> Proxy
    Sandbox --> Proxy
    Proxy --> Web
    Web --> Target
    Verify --> Web
    Run --> Store
    Loop --> Store
```

For the crate-by-crate design, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Commands

### CLI

| Command | Purpose |
| --- | --- |
| `drogonclaw` or `drogonclaw tui` | Open the console. |
| `drogonclaw pentest <url>` | Run the engine against a target. |
| `drogonclaw agent "<objective>" --target <url>` | Run the model-driven agent. Options: `--provider`, `--model`, `--max-steps`, `--workspace`, `--sandbox`, `--sandbox-network`, `--proxy`, `--browser`, `--search-url`, `--judge`, `--skills`. |
| `drogonclaw solve <url>` | Run the agent on a challenge and write Markdown and JSON reports. |
| `drogonclaw runs list \| show <id> \| verify <id>` | Work with stored runs. |
| `drogonclaw scope check --scope <s> <url>` | Test whether a URL is in scope. |
| `drogonclaw bench <spec.json>...` | Score the engine against labelled findings (no model). |
| `drogonclaw agents` | List the engine's agents and what each one checks. |

Every subcommand accepts `--db` to choose the run database. Run `drogonclaw <command> --help` for each one's options.

### Console keys

| Key | Action |
| --- | --- |
| `/` | Open the command menu. Tab completes. Enter runs. |
| `Esc` | Stop a running scan or agent. Otherwise clear the prompt. |
| `Ctrl+C` | Clear the prompt. Twice on an empty prompt, exit. |
| `Ctrl+D` | Exit. |
| `Ctrl+L` | Clear the screen. |
| `Ctrl+U` | Clear the input line. |

### Slash commands

**Scans and results**
| Command | Description |
| --- | --- |
| `/scan [url] [ports] [--authorized]` | Run an assessment. An empty URL uses your default target. |
| `/findings [run-id]` | Verified findings with the request and evidence behind each one. |
| `/timeline [run-id]` | Agent log: requests, findings and timing. |
| `/runs [run-id]` | Recorded assessments, or one run's summary. |
| `/status` | The current run: phase, time, requests, findings. |
| `/agents` | The agents and what each one checks. |

**Settings**
| Command | Description |
| --- | --- |
| `/setup` | Configure the default target, ports, login and theme. |
| `/login <url> <user> [user-field] \| off` | Save a login for scans. The password is asked for and kept in memory. |
| `/auth cookie name=value \| header 'Name: value' \| off \| show` | Session credentials, for this session only. |
| `/config [show] \| set KEY VALUE` | View or change scan settings. |
| `/key [provider] \| show` | Store a provider's API key. Input is hidden. |
| `/model [provider] [model-id]` | Show or set the model. |
| `/theme [ember\|light\|dracula]` | Switch the colour theme. |

**Session**
| Command | Description |
| --- | --- |
| `/health` | Run history, settings and engine status. |
| `/help` | All commands and keys. |
| `/new` | Forget the last run and clear the screen. |
| `/clear` | Clear the screen. |
| `/copy` | Save the transcript to a file. |
| `/exit` (`/quit`) | Leave DrogonClaw. |

Free text in the console starts an agent run on the URL it mentions. A non-local URL needs `--authorized` in the same message.

---

## Development

```bash
cargo build --workspace              # build every crate
cargo test --workspace               # run all tests (local fixtures; no internet or API key)
cargo build --release -p dc-cli      # release binary at target/release/drogonclaw
drogonclaw bench bench/juice-shop.json --strict   # engine regression check
```

Docker-backed sandbox tests and Chromium-backed browser tests skip when those tools are missing.

### Repository structure

```
Cargo.toml                 workspace
crates/
  dc-scope/                host, wildcard, IP and CIDR scope rules
  dc-engine/               checks, HTTP layer, scheduler, CVSS, dedup, proxy, verify
  dc-llm/                  providers, structured tool calls, JSON extraction
  dc-agent/                agent loop, tool registry, evidence, sandbox, browser, search, skills, reports
  dc-store/                run history (SQLite)
  dc-tui/                  console
  dc-cli/                  the drogonclaw binary
containers/scanners/       Dockerfile for the sandbox scanner image
skills/                    34 skill checklists
bench/                     labelled benchmark specs
docs/                      architecture, comparison with Strix, roadmap
assets/                    logo
```

---

## Documentation

| Document | Description |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Crates, engine phases, agent loop, sandbox, proxy, browser, verification |
| [docs/STRIX_COMPARISON.md](docs/STRIX_COMPARISON.md) | Capability comparison with Strix, and the remaining gaps |
| [docs/PENTEST_ROADMAP.md](docs/PENTEST_ROADMAP.md) | Plan toward a fully functional web pentesting tool |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development rules and layout |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting |

---

## Security

DrogonClaw is built for authorized security testing only. Report vulnerabilities through [SECURITY.md](SECURITY.md). Never run it against networks without explicit written consent.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Make sure `cargo build --workspace` and `cargo test --workspace` pass before you open a pull request.

## Disclaimer

DrogonClaw is designed for **authorized security testing only**. Always get explicit permission before testing any system. Unauthorized access to computer systems is illegal.

## License

GNU AGPL v3. See [LICENSE](LICENSE).

---

## Star History

<a href="https://star-history.com/#0xP4X/drogonclaw&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=0xP4X/drogonclaw&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=0xP4X/drogonclaw&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=0xP4X/drogonclaw&type=Date" />
  </picture>
</a>
