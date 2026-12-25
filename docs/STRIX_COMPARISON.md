# DrogonClaw and Strix: capability and architecture comparison

Strix is the clone at `/home/astra/Documents/strix` (v1.5.2, commit 597aae6). DrogonClaw is this workspace. Strix's column describes what its code does, from the files named. Its benchmark claims are not checked here, and this document does not compare test results.

## Architecture

| Area | Strix | DrogonClaw |
|---|---|---|
| Language and runtime | Python, OpenAI Agents SDK, LiteLLM for providers | Rust, tokio, reqwest; provider calls are hand-written in `dc-llm` |
| Who decides the next step | The model, through native function calling (`strix/core/execution.py`) | The model, through one JSON action in plain text (`dc-agent/src/actions.rs`) |
| Multi-agent | A graph of agents: `create_agent`, `wait_for_agents`, `send_message_to_agent` (`strix/tools/agents_graph/tools.py`) | Parallel child agents: `parallel` runs up to 4 child loops at once on separate objectives. They share the request budget and report findings, coverage and candidates back to the lead. Children cannot start children or ask the operator. The engine also runs concurrent checks in phases (`dc-engine/src/run.rs`) |
| Execution isolation | Docker sandbox with a Kali image, shell and scanners run inside it (`strix/runtime`, `containers/Dockerfile`) | Docker sandbox for shell commands (`dc-agent/src/sandbox.rs`): workspace-only mount, owner uid, all capabilities dropped, read-only root. Network: none by default; `scoped` mode gives an outbound allowlist enforced by iptables (target and `--sandbox-allow` entries, port-limited where given), with a privilege drop so commands cannot change the firewall; `host` mode for full access. Scanner image `drogonclaw/scanners`. Host shell only with `--host-shell` |
| Traffic capture | Caido proxy inside the sandbox, with replay (`strix/tools/proxy`) | Local recording proxy (`dc-engine/src/proxy.rs`) for shell traffic. Plain HTTP is forwarded through the scope check and the budget, and HTTPS is tunnelled without decryption. Tools: proxy_list, proxy_view (evidence), proxy_replay. The engine's own requests are recorded in the ledger |
| Browser | Agent browser tool (`strix/tools/agent_browser`) | `browser` tool: headless Chromium through the proxy (`dc-agent/src/browser.rs`). Renders JavaScript, returns text, forms, inputs, scripts and links, and the rendered DOM is evidence. Needs the proxy, so page requests are scope-checked. Interaction (clicks, typing) is not built |
| Deterministic checks | Left to the model and to the tools it runs | The main strength: `dc-engine` checks with a quote that must appear in stored evidence |
| Context management | Compaction and a context budget (`strix/llm/compaction.py`, `context_budget.py`) | Folded memory of older steps, with evidence IDs kept (`dc-agent/src/agent.rs`, built in this change) |
| Persistence | Per-run directory, sessions, hooks (`strix/core/sessions.py`, `hooks.py`) | SQLite store with schema versioning (`dc-store`) |
| Interfaces | CLI, Go terminal UI over a Python backend, a web viewer (React), and a cloud product | CLI and a ratatui console |

## Agent tools and surface

| Capability | Strix | DrogonClaw |
|---|---|---|
| Shell and scanners | `exec_command`, `write_stdin`, with nmap, nuclei, sqlmap, ffuf and more in the image | Only what the operator approves through `shell`; no bundled scanners |
| Code editing | `apply_patch` (`strix/tools/apply_patch`) | `write_file` with approval |
| Notes and todo | `notes`, `todo`, `thinking` tools | `unknown` and `resolve` records only |
| Coverage | `record_coverage` with outcome and evidence | Automatic coverage records for http, probe, crawl, test, headers and port (built in this change) |
| Threat model | `get_threat_model` read before testing | `threat_model` recorded by the agent (built in this change) |
| Candidate closure | confirmed, ruled_out or open_proof_gap | candidate open, confirmed, ruled_out or proof_gap (built in this change) |
| Finding validation | Counterevidence and confidence required; validation agents build PoCs | Counterevidence and confidence required (built in this change); quote must be in evidence |
| Reporting | `create_vulnerability_report` with CVSS 3 scoring computed by the `cvss` package; LLM deduplication | Markdown and JSON reports with CVSS 3.1 scores (`dc-engine/src/cvss.rs`). Observations with the same root cause are merged in reports (`dc-engine/src/dedup.rs`): SQL checks on one parameter, header checks per host. The store keeps every raw finding. Deduplication is rule-based, not by an LLM |
| Web search | `web_search` tool | `web_search` over an operator-chosen SearXNG endpoint (`--search-url`, `dc-agent/src/search.rs`). Queries naming the target are refused, and 10 searches per run. No default provider |
| Skills | 60 markdown skills in 9 categories, loaded with `load_skill` (up to five per call) | 34 markdown skills in `skills/` (web vulnerability classes, API and auth checks, business logic, race conditions, browser-based checks), loaded with `skill`. Each file has a test for its name, title and "Use when" line. No cloud, framework or protocol-specific skills yet |
| Operator interaction | `wait_for_user` | `ask_user` |
| Action approval | LLM judge sorts actions into deletes_data, changes_target, disrupts_service, safe (`action_approvals.py`) | Rule categories, plus an optional model judge (`--judge`, `dc-agent/src/agent.rs`). The judge can only let through a command the rules did not classify and that it marks safe. It cannot approve writes or rule-classified risks. Scope refusal still comes first |

## Where DrogonClaw is ahead

- Every engine finding is checked by code. The quote has to be in the stored response, and the request and excerpt are kept. Strix's findings rest on the model's report and on validation agents.
- The engine runs concurrently without a model, so a scan costs no API calls. Strix needs a model for every step.
- The out-of-scope refusal happens in code, before any command runs or any request is sent.
- The engine's secret handling masks values and redacts passwords, tokens and cookie values in previews and reports.

## Where Strix is ahead

- Breadth. Strix ships the tools, the sandbox, a proxy, a browser and a large skill library. DrogonClaw has none of the proxy, browser or bundled-scanner pieces.
- Multi-agent orchestration with messaging and waiting. DrogonClaw's agent is one sequential loop.
- Native tool calling. Each Strix step uses the provider's structured function interface. DrogonClaw parses JSON from free text, which is more fragile.
- Isolation. Commands run in a container, not on the host.
- Action judgement and reporting maturity: CVSS scores, dedup, and a fuller reporting pipeline.

## Improvements made so far

1. Context folding (older steps keep their evidence ids in one-line digests).
2. Candidate and coverage records, counterevidence and confidence on findings, a threat-model action, and the `bench` command.
3. Native tool calling. `dc-llm` sends tool schemas to OpenAI-compatible and Anthropic providers and reads structured tool calls back. Ollama keeps the JSON text path. A call is turned into the same JSON action the text path uses, so the loop is unchanged.
4. Typed tool registry (`dc-agent/src/registry.rs`). Each tool declares its parameters and their types. The registry gives the model the schemas and rejects missing or mistyped arguments before any tool runs.
5. Approval risk categories. Each shell or write request is labelled deletes_data, changes_target, disrupts_service or review, and the label is shown to the operator.
6. CVSS 3.1 base scores (`dc-engine/src/cvss.rs`), computed from a vector per check. Reports show the score and rating.
7. Seven new skills (12 in total): JWT signature bypass, IDOR, reflected input, SSRF, path traversal, mass assignment and API spec discovery.

## Remaining gaps, in priority order

The proxy records plain HTTP and tunnels HTTPS without decrypting it; decrypting would need a CA in the sandbox. The browser cannot click or type yet. Search needs an endpoint the operator provides. Scoped networking does not reach the proxy or browser; use host networking for those. The judge is advisory: it relaxes only unclassified commands.

1. **Wider scanner set.** The image carries nmap, sqlmap, ffuf, curl, jq and netcat. Strix also bundles nuclei, wapiti, arjun, httpx, katana, trufflehog and others. Each is a package or binary to add to `containers/scanners/Dockerfile`.
