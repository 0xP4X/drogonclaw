# Changelog

## Unreleased: Rust rewrite

The project was rebuilt in Rust as a Cargo workspace. The Go implementation was removed.

### Engine
- Concurrent checks: ports, headers, discovery with soft-404 baseline, crawling (links, forms, JavaScript API paths, secrets, source maps), injection (reflection, error-based and blind SQL injection, open redirect with allowlist bypass, path traversal, template injection, stack traces, JSON login SQL injection and authentication bypass), and an access check for authenticated scans.
- Every finding carries its request line, status and excerpt; a control request guards the injection checks.
- Scope, request budget, per-host concurrency and body limits in one HTTP layer.
- Authenticated scans with a fail-closed login.
- CVSS 3.1 base scores; root-cause merging for reports.
- Replay verification of stored findings (`runs verify`).
- Recording proxy (`dc-engine/src/proxy.rs`).

### Agent
- Model-driven loop with providers for Ollama, OpenAI-compatible APIs and Anthropic, using structured tool calls where the provider supports them.
- A typed tool registry with argument checks.
- An evidence ledger; findings must quote stored evidence and carry counterevidence and confidence.
- Candidate hypotheses with closure states, coverage records, threat-model notes.
- Parallel child agents.
- Workspace shell and file tools behind an approval gate with risk labels; optional model judge for unclassified commands.
- Docker sandbox with no host mounts, dropped capabilities and a scanner image; `host` and `scoped` networking (`scoped` uses an iptables allowlist and a privilege drop).
- Intercepting proxy tools (`proxy_list`, `proxy_view`, `proxy_replay`).
- Headless Chromium browser tool through the proxy.
- Optional SearXNG web search.
- 34 skills in `skills/`.

### Console and CLI
- Console with setup, scan, agent chat, model and key management, and a live panel.
- `pentest`, `agent`, `solve`, `runs list|show|verify`, `scope check`, `bench`, `agents`.

### Removed
- The Go implementation, its web console, and its scripts.
- The `attic/` folder of the earlier shell-out design, and the old example plan.

### Known limits
- The model agent has not been measured against a benchmark.
- No automated checks for stored or DOM XSS by execution, SSRF, command injection, XXE, GraphQL, cross-role authorization, or race conditions. Skills describe how the agent can test them.
- No network infrastructure, cloud, mobile or Active Directory testing.
- HTTPS through the proxy is not decrypted. The browser cannot click or type.
