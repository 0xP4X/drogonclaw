# Contributing to DrogonClaw

## Setup

```bash
cargo build --workspace
cargo test --workspace
docker build -t drogonclaw/scanners:latest containers/scanners   # optional, for sandbox tests
```

## Rules

- **Scope and authorization are non-negotiable.** Every new request path goes through `dc-engine::net::Web`, which enforces scope and the request budget. Every new command path goes through the approval gate (`dc-agent::policy`) and the scope check (`dc-scope`).
- **Findings need proof.** A new check must describe the proof in its code and in the README. It must not report a finding from the status code alone when the response body can prove more.
- **Evidence is stored.** Anything the model quotes must exist in the evidence ledger.
- **No secrets in code, logs, or fixtures.** Test values must be obviously fake (for example `nvapi-SECRETVALUE1234`).
- **Tests stay offline.** Tests use local fixture servers. Tests that need Docker or Chromium skip when those are missing.
- **Keep the docs in step.** If a flag, tool, or check changes, update `README.md`, `docs/ARCHITECTURE.md` and `CHANGELOG.md` in the same change.
- **Comments.** Only where the code cannot say the same thing.

## Layout

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Skills are markdown files in `skills/`; each needs a title, then a "Use when" line. The library test checks this.

## Benchmarks

`drogonclaw bench bench/juice-shop.json --strict` runs the engine against the local Juice Shop. Add labelled specs in `bench/`. Label only findings you have checked by hand against the live target.

## Commits

Keep commits focused. Do not commit `target/`, databases, reports, or anything under `juice/` or `.claude/`.
