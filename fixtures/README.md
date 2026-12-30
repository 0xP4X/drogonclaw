# Fixtures: known answers for the engine and the agent

The `dc-fixtures` crate serves one app in two builds, and a model stand-in:

- **vulnerable**: one weakness for each class in `bench/vulnerable.json`.
- **patched**: the same app with those weaknesses fixed and the security headers set. Any finding on it is a false positive.
- **model**: an OpenAI-compatible chat endpoint that asks for one more probe per call and reports fixed token usage. It tests cost accounting without a paid model.

## Run the measurement

```bash
cargo run -q -p dc-cli -- bench fixtures/bench/vulnerable.json fixtures/bench/patched.json
```

`--strict` exits 1 when an expected finding is missing or a false positive appears. `--json` prints the scores.

Each spec names a `build`, so bench starts that build itself. To serve a build by hand:

```bash
cargo run -q -p dc-fixtures -- vulnerable 9101
cargo run -q -p dc-fixtures -- model http://127.0.0.1:9101 9201
```

## Try the cost cap offline

With both fixtures running, this costs nothing:

```bash
OPENAI_API_KEY=fixture-key cargo run -q -p dc-cli -- agent "probe the product search" \
  --target http://127.0.0.1:9101/ --provider openai --base-url http://127.0.0.1:9201 \
  --model fake-model --max-steps 50 --max-cost 0.01 --price-input 1 --price-output 1 --no-record
```

The fake model's usage is fixed at 1,000 input and 200 output tokens per call, so the cost is a test value, not a measurement of a real model.

## What the first measurement showed

The first run used a spec written before the engine was run. It scored the vulnerable build at 22 of 24 and the patched build at one false positive (`open-port`).

Then the spec was corrected, and the corrections are recorded here:

1. `hsts-missing` and `cookie-secure-missing` were removed from the ground truth. The engine applies both only over HTTPS (`crates/dc-engine/src/headers.rs`, lines 27 and 57), and this fixture serves plain HTTP. The engine was right.
2. Three weaknesses that the fixture really has were added. `sql-error` on `/rest/user/login` (the quote returns a SQLite error), `reflected-unencoded` on `/tpl` (the name is echoed raw), and `secret-generic` in `app.js`. The engine found all three.
3. `open-port` is listed under `ignore`. It reports the web port, which an app must have open, so it is a property of the target and not a weakness. Both specs ignore it, and the output counts the ignored findings.

After the corrections the vulnerable build scores 25 of 25, and the patched build scores 0 false positives. The uncorrected numbers are above, so a reader can judge the change.

As a check that the false-positive count works, the vulnerable build scored as clean gives 25 false positives, one for each of its findings.

## Limits

- The HSTS and Secure-cookie checks are not exercised, because the fixture does not serve HTTPS.
- Engine runs make no model calls, so their cost is zero by construction. Real model cost needs an agent run against a paid model, which has not been done.
- The engine's own tests (`crates/dc-engine/tests/engine.rs`) still carry a separate copy of the fixture routes. They should move to this crate later.
