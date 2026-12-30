# DrogonClaw v3: a web agent that proves what it reports

Status: design. Nothing in this document is built yet, except where a section says "exists". Baseline: commit `ce839a1` plus the uncommitted console and agent changes from this session. Every claim about the current code was checked against the files named.

## 1. The bar

The goal is an agent that scans an authorized web target, chooses what to test, proves each weakness, and shows what it did and how.

Strix is the comparison. Its published result is the XBEN benchmark: 104 CTF-style challenges, 96% solved in black-box mode for v0.4.0, about $337 for 100 challenges and about 19 minutes per challenge (`/home/astra/Documents/strix/benchmarks/README.md`). That is a solve rate only. It reports no false positives and no patched targets. The numbers are Strix's own, and I have not reproduced them.

DrogonClaw surpasses Strix only if it wins on measures that Strix does not publish:

| Measure | How it is taken | Target |
|---|---|---|
| Recall | Confirmed findings on vulnerable fixtures (section 6) | At least Strix's solve rate on the same challenges, same model class, same caps |
| False positives | Confirmed findings on patched fixtures, where nothing should be confirmed | Zero |
| Reproduction | Share of reported findings that `drogonclaw runs verify` replays | 100% of confirmed findings |
| Cost | USD per confirmed finding, from usage accounting (missing today, section 5.2) | Reported, and lower than Strix's per-challenge cost on the same set |
| Local evidence | Whether callbacks and evidence stay on the operator's machine | Yes, by default |

No surpassing claim is made until these numbers exist.

## 2. Where DrogonClaw stands

Checked against the code:

| Area | Status | Evidence |
|---|---|---|
| Deterministic checks | 46 check IDs in the CVSS table, including reflected input, SQL error and boolean SQL injection, template injection, open redirect, path traversal, exposed files, headers, cookies, CORS, and secrets | `crates/dc-engine/src/cvss.rs` (the check list), `inject.rs` |
| Finding acceptance in the agent | A `finding` is accepted when its quote appears in stored evidence and it gives a counterevidence and a confidence. No proof is run | `crates/dc-agent/src/tools.rs` (`finding`) |
| Replay | GET findings, header findings and open ports are replayed. POST bodies are not stored, so POST findings cannot be replayed | `crates/dc-engine/src/verify.rs:96` |
| Access checks | Anonymous versus one authenticated session only. No multi-identity matrix | `crates/dc-engine/src/access.rs` |
| Classes that exist only as skill checklists | SSRF, XXE, JWT, CSRF, IDOR, command injection. The engine has no check for them | `skills/` (34 files), absent from the check list |
| Out-of-band callbacks | None. The only `callback` matches are redirect parameter names | `crates/dc-engine/src/checks.rs` |
| Browser | Renders pages through the proxy. Cannot click, type or submit | `crates/dc-agent/src/browser.rs` |
| Usage and cost | Not read from any provider response | `crates/dc-llm/src`, `crates/dc-agent/src` (none found) |
| Store | Schema version 2. A newer database is refused | `crates/dc-store/src/lib.rs:7` |
| Benchmarks | `drogonclaw bench` scores a run against a spec of expected and forbidden findings | `crates/dc-cli/src/bench.rs` |
| CTF mode | `solve` runs the agent until a flag appears | `crates/dc-cli/src/main.rs` (`solve_command`) |
| Parallel agents | Up to four child loops. Children cannot start children | `crates/dc-agent/src/agent.rs` |

## 3. Strix, read from its code

Paths in this table are relative to the Strix clone at `/home/astra/Documents/strix` (v1.5.2, commit `597aae6`).

| Point | What the code does | Where |
|---|---|---|
| Verification | Done by instruction. The system prompt tells the model to spawn validation agents that "build and run concrete PoCs". Nothing in code checks a PoC before a finding is filed | `strix/agents/prompts/system_prompt.jinja:207`, `strix/skills/coordination/root_agent.md:74` |
| Out-of-band | Through nuclei's interactsh, which is an external service, on by default. `-ni` turns it off | `strix/skills/tooling/nuclei.md:24` |
| Cost limit | `--max-cost` in USD, with warnings as the limit nears, and cost shown in the UI | `strix/interface/cli_args.py:213`, `strix/interface/utils.py` |
| Reporting | Filed with `create_vulnerability_report`. The finish instructions require PoC-backed findings to use it | `strix/tools/finish/tool.py:137` |
| Remediation | The report carries fix locations and fix text, written by the model | `strix/agents/prompts/system_prompt.jinja:334` |
| Agents | A graph of agents that message each other | `strix/tools/agents_graph/` |
| Skills | 60 markdown skills | `strix/skills/` |

Strix is ahead on breadth (skills, tools, browser interaction, a sandbox image that includes scanners in `containers/Dockerfile`), on its agent graph, on cost control, and on remediation text. DrogonClaw should match those where they matter for the benchmark.

Strix is behind on three points that matter here:

1. Its verification depends on the model following instructions. DrogonClaw can make it a code path.
2. Its out-of-band channel reaches a third-party service by default. DrogonClaw can keep callbacks local.
3. It publishes no false-positive figure. DrogonClaw can measure one, and publish it.

## 4. Principles

1. **Proof before report.** The model proposes a finding. A verifier in code confirms it. A finding without a passing proof is stored as `model-asserted` and kept out of the headline counts.
2. **Deterministic first.** Checks and scanner adapters run before any model call. The model spends its budget where the checks are inconclusive.
3. **Shared state, not messages.** Child agents and the lead agent share the candidate ledger and the evidence store. They do not send free-form messages to each other.
4. **Limits in code.** Every request, callback token, browser navigation and scanner request goes through the scope check and the request budget. Cost (USD), steps and requests each stop a run with a partial report.
5. **Local by default.** Callbacks, evidence and logs stay on the operator's machine.
6. **Measured.** Every capability has a fixture with a known answer. Every release is scored on vulnerable and patched fixtures.
7. **Proof ceiling.** A proof stops at the least it needs to show the weakness: a constant read, a marker, a version string, a callback. It does not extract data beyond that, persist, move laterally, or send payloads that change or delete data.

## 5. Changes

### 5.1 Proof object (`dc-engine`, new `proof.rs`)

```text
Proof {
    check, target, method, headers,
    body,                      // with credential fields as placeholders
    control: Option<Request>,  // the same request with the input changed to a harmless value
    assertion: Assertion,
    replay: String,            // the same request as a curl command
}

Assertion =
    BodyContains { needle }
  | StatusChanged { from, to }
  | DifferentFromControl
  | TimingDelta { baseline_ms, observed_ms, repeats }
  | BrowserMarker { token }
  | OobHit { token, from_ip }
  | ObjectOwnedBy { identity, object_id, field }
  | TokenAccepted { forged_token }
```

The verifier runs the proof and returns one of the existing verdicts: reproduced, changed, not found, unverifiable (with a reason), or error. The existing verdict type is in `verify.rs`.

Every engine check builds its proof, and emits a finding only when the verifier passes on that same proof. A check therefore cannot report what its own verifier rejects.

The agent's `finding` tool takes a `proof_id`, the id of a proof the agent built with a tool. The engine runs the verifier before recording the finding. The quote rule stays as supporting evidence, but a quote alone no longer confirms a finding. This changes behaviour that the tests currently assert, and those tests must change with it.

Storage: a `proof_json` column in the findings table, with a schema v3 migration. Existing rows keep their evidence fields.

### 5.2 Usage and cost accounting (`dc-llm`, `dc-agent`)

- Read token usage from each provider's response: prompt and completion tokens for OpenAI-compatible and Anthropic providers. Count reasoning tokens inside completion tokens, because some models report them separately.
- A price table per model in the settings file, editable by the operator.
- `--max-cost` in USD. The run stops cleanly at the limit and keeps a partial report. Warn at 80%.
- The report shows cost per run, per agent and per confirmed finding.

Without this, the cost measure in section 1 cannot be taken. Strix already has the equivalent (`--max-cost`), so this is parity, and it comes first.

### 5.3 Out-of-band listener (`dc-engine`, new `oob.rs`)

- A local HTTP listener on an address the operator chooses. The default is `127.0.0.1`. For Docker targets, use the bridge address.
- Each probe gets a random token in its path, for example `/oob/<token>`. A proof is a hit with that token, from the target's address, within a time window.
- The listener accepts only tokens it issued and logs each source address.
- Callbacks go only to in-scope targets.

Limits: the target must be able to reach the listener. A remote target needs a listener on a host the operator controls. DNS callbacks are out of scope for v3.

Classes that use it: blind SSRF, blind XXE, and command injection with a callback.

Difference from Strix: no third-party service by default. Strix's nuclei path uses interactsh unless the operator passes `-ni`.

### 5.4 Multi-identity access matrix (`dc-engine`, extends `access.rs`)

- Identities: anonymous, plus up to four configured accounts. Each is a login the operator supplies (password asked at run time, never stored) or a cookie or header.
- Targets: endpoints with object identifiers (numeric or UUID path segments, `id` and `*_id` parameters), from the crawl and from API specifications.
- BOLA and IDOR proof: identity B receives an object that identity A owns. The match uses a value A's own response contains, such as an email, username or identifier. A control request with a nonexistent identifier must differ.
- Function-level proof: a user-role identity gets a 2xx response from an admin-only path. The anonymous identity must get 401 or 403 on the same path.
- The report includes the full matrix: endpoints by identities, each cell showing status and size.

### 5.5 New engine checks for classes that are skill-only today

| Check | Proof | Depends on |
|---|---|---|
| `ssrf` | OOB hit from the target after the listener URL is injected. Control: an unroutable address gives no hit | 5.3 |
| `xxe` | An OOB hit from the parser, or the content of a constant, known file | 5.3 |
| `jwt-alg-none` and `jwt-weak-secret` | A forged token is accepted on a protected endpoint. Control: a tampered signature is rejected | 5.4 |
| `csrf` | A state-changing form with no token is accepted from a foreign origin. Writes need `--allow-writes` | 5.4 |
| `command-injection` | A marker the command prints (for example `dc49ab` from `$((7*7))`). No write, delete or network commands in the payloads | none |
| `idor` | Section 5.4 | 5.4 |

Each check ships with a vulnerable fixture and a patched fixture (section 6).

### 5.6 Browser interaction (`dc-agent`, extends `browser.rs`)

- Actions: `open`, `click` (selector or visible text), `fill`, `submit`, `wait_for`, and `read_marker`.
- An init script runs before the page's own scripts. It records dialogs, console errors and a `__dc_hits` list.
- Reflected XSS: a payload with a marker, then a check that the marker ran. Stored XSS: submit the payload, load the page that shows it, then check the marker. DOM XSS: put the payload in the query or fragment, then check the marker.
- Page navigation goes through the proxy, so scope applies.
- The model cannot run arbitrary JavaScript in the page. Only the fixed marker functions are available.

### 5.7 Scanner signals become candidates (`dc-engine`, new `signals.rs`)

- Adapters for nuclei (run with `-ni` by default, JSON output) and ffuf (discovery), run in the sandbox. sqlmap comes later.
- A signal becomes a candidate with its source recorded. The engine's verifier replays the matching request with a control. Only a verified result becomes a finding.
- Raw scanner output never goes to the model as a finding.

Difference from Strix: its scanner output goes to the model, which decides what it means.

### 5.8 Replay for POST and JSON bodies (roadmap item 3)

- Store the method, content type and body. Credential fields are stored as placeholders such as `{{login.password}}`, and the session fills them in at replay.
- The stored body is redacted. The replay is not.
- This also fixes the masked-login-token case in the current verification report.

### 5.9 Self-verifying checks (roadmap item 4)

Covered by 5.1. Each check's proof includes its control request, and the verifier is the same code the replay uses.

### 5.10 Reporting (roadmap item 5, plus more)

- Each finding shows its proof as numbered steps, the curl command that replays it, the expected and observed result, and the verifier's verdict.
- Remediation text comes from a template for each class. The model may polish it, but the template is the default, so the report does not depend on the model.
- SARIF output for CI.
- The "how it was done" timeline, which the console shows already, goes into the Markdown and JSON reports.
- The access matrix from 5.4 goes into the report.

### 5.11 Orchestration

- Keep the lead agent and parallel children. Children write candidates and proofs to the shared store, and the lead reads them.
- Resume: the run checkpoints after each step (step log, ledger ids, candidates) in `dc-store`. A new command, `drogonclaw runs resume <id>`, continues from the checkpoint.
- Model routing: a cheap model for folding and summaries, a stronger model for planning and hypotheses. Two settings, `planner_model` and `worker_model`.

### 5.12 Console

The console follows the "one prompt" model. Free text or `/scan` starts a run, and no setup is needed beyond the first-run questions and `/key`.

While a run is active, the screen shows:
- the plan, as the list of candidates with their states;
- each step, with its proof status;
- a cost meter and a budget bar;
- write and shell approvals inline (the existing approval categories).

When the run ends, the result block shows the verified findings with their proofs, the list of what was not tested, cost, time and the report path.

This is the interface work. It comes after the engine work it depends on.

## 6. Measurement

### 6.1 Fixtures (ours)

One vulnerable build and one patched build for each class: SQL injection, reflected, stored and DOM XSS, SSRF, XXE, JWT, IDOR and BOLA, CSRF, command injection, open redirect, path traversal, template injection. A manifest records the ground truth for each build.

- The engine run needs no model. It runs in CI.
- The agent run uses a model with a step cap and a cost cap.
- Metrics per release: recall on vulnerable builds, false positives on patched builds (target zero), reproduction rate, USD per confirmed finding, steps, and wall time.

The existing integration tests already run local fixture servers (`crates/dc-engine/tests/engine.rs`, `crates/dc-agent/tests/agent.rs`). The fixtures build on them.

### 6.2 Juice Shop and DVWA

Run for coverage and discussion only. Neither has a ground-truth manifest, so their results are not used to claim recall or false positives.

### 6.3 XBEN

Strix's benchmark: 104 Docker challenges from the external `usestrix/benchmarks` repository. Running it needs:
- your approval to download the external repository;
- an API budget. Strix's figure is about $337 for 100 challenges, with its model. Ours would be capped.

If approved, the run uses the same model class and the same step and cost caps, and the results include every failure.

## 7. Roadmap

Each phase ends with a measured result, not only code.

| Phase | Work | Exit criterion |
|---|---|---|
| 0. Measure | Usage and cost accounting (5.2). Fixture manifest and patched builds for the existing classes. `bench` reports false positives and cost | `drogonclaw bench` prints cost and false positives on the existing fixtures |
| 1. Proof gate | `Proof` type and schema v3 (5.1). POST replay (5.8). Verifier-gated `finding`. Self-verifying checks (5.9). Curl reproduction (5.10) | Every confirmed finding on the fixtures has a proof that `runs verify` reproduces. Zero engine findings on patched builds |
| 2. Classes Strix cannot prove in code | OOB listener (5.3). Access matrix (5.4). SSRF, XXE, JWT, CSRF, command injection, IDOR (5.5) | Each new check finds its vulnerable build and stays silent on its patched build |
| 3. Browser proofs | Interaction actions and marker proofs (5.6) | Reflected, stored and DOM XSS fixtures each pass; patched builds stay silent |
| 4. Signals and reporting | nuclei and ffuf adapters (5.7). SARIF and full reports (5.10). Resume (5.11) | A nuclei finding that the engine verifies appears; a finding that does not verify is not reported |
| 5. Publish | XBEN, if approved (6.3). Juice Shop and DVWA coverage (6.2). Results table | Numbers in section 1 are filled in, including the failures |

Model routing (5.11) and parameter fuzzing against in-scope endpoints are optional and come after phase 4.

### Phase 0: status

Done, with three gaps listed below.

- Usage is read from every provider's reply. `--max-cost` stops the CLI agent at the cap, warns once at 80%, and refuses a cap without prices.
- Bench starts the bundled builds itself, counts false positives on the patched build, and prints cost.
- The fixtures measure 25 of 25 expected findings on the vulnerable build and 0 false positives on the patched build. The spec was corrected after the first run, and the corrections are recorded in [fixtures/README.md](../fixtures/README.md). The cost run used a fake model, so its figures are test values.

Not done: a price table in the settings file (prices are per-run flags for now), cost in stored reports and in the console, and a run against a paid model. Fuzzing would send unusual input to in-scope parameters within the request budget, and every anomaly would be a candidate that the verifier must confirm.

## 8. Limits

The design does not include:
- discovery of unknown vulnerabilities in software the operator does not own;
- exploit development for unknown or unpatched software, or shellcode;
- persistence, lateral movement, or credential harvesting beyond the operator's own login;
- payloads that change, delete or exfiltrate data beyond the proof. SQL payloads are limited to reads, and command payloads to markers;
- callbacks or evidence sent to a third-party service by default;
- state-changing checks without `--allow-writes`.

Payload limits are enforced in code, not only in the prompt.

## 9. Decisions needed

1. Approve downloading the XBEN benchmark (section 6.3), and set the API budget for a full run.
2. Choose the model class for benchmarks. In testing, the NVIDIA endpoint timed out on four of the seven models tried, two returned 404 for this account, and `nvidia/nemotron-3.5-lightning-30b-a3b` answered.
3. Allow the OOB listener to bind beyond localhost, which Docker targets need.
4. Accept a schema v3 migration. Existing runs stay readable.
5. Commit the uncommitted work before Phase 0. Eight files are modified.

## 10. What to build on

- The engine's checks, scope, budget and evidence store (`dc-engine`, `dc-scope`, `dc-store`).
- Replay and root-cause merging (`verify.rs`, `dedup.rs`).
- The agent's candidate, coverage, threat-model and parallel-child records (`dc-agent`).
- Native tool calling and the typed tool registry (`dc-llm`, `registry.rs`).
- The bench command (`bench.rs`) and the fixture servers in the tests.
- The console and its report, from this session.
