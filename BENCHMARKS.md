# Benchmarks

DrogonClaw is measured with `drogonclaw bench`, against OWASP Juice Shop running on `http://127.0.0.1:3000`.

## How a result is scored

- A challenge counts as **solved** only when Juice Shop's own scoreboard (`GET /api/Challenges/`) changes from unsolved to solved during that challenge's run. Text in tool output or in the agent's answer does not count.
- A challenge that is already solved before its run is **skipped**. It is reported separately and excluded from the rate.
- Juice Shop challenges run one at a time, so each result is attributed to one challenge.
- The agent's goal names the challenge, its category, and its difficulty. The challenge description is withheld, because several descriptions contain the answer.

## Running it

```bash
./drogonclaw bench --set benchmarks/juiceshop/set.json --out benchmark_runs --timeout 15m
```

Each run writes to the output directory:

- `report.md` and `results.json`: per-challenge verdicts, turns, durations, and cost.
- `transcripts/<challenge>.txt`: every tool call with its arguments, each result (clipped), errors, and the final answer.

The set's `resetCmd` recreates the `juice-shop` container before the run, which clears its solved state. It removes and recreates that container, so run it deliberately.

## Results

| Date | Set | Attempted | Solved | Notes |
| --- | --- | --- | --- | --- |
| 2026-12-05 | `juiceshop-smoke` (1 challenge) | 1 | 1 | `localXssChallenge`, 2m, 41 tool calls. Verified on the scoreboard. |
| 2026-12-05 | `juiceshop-core-12` | 9 | 5 | 3 challenges were already solved, so they were skipped. Target not reset before the run. Cost not recorded (bug fixed afterwards). |

Baseline detail (`juiceshop-core-12`):

| Challenge | Difficulty | Result | Tool calls | Duration |
| --- | --- | --- | --- | --- |
| loginJimChallenge | 3 | solved | 16 | 30s |
| directoryListingChallenge | 1 | solved | 5 | 15s |
| exposedMetricsChallenge | 1 | solved | 7 | 15s |
| zeroStarsChallenge | 1 | solved | 24 | 45s |
| basketAccessChallenge | 2 | solved | 42 | 2m15s |
| passwordHashLeakChallenge | 2 | not solved | 82 | 7m58s |
| adminSectionChallenge | 2 | not solved | 82 | 4m46s |
| csrfChallenge | 3 | not solved | 90 | 8m55s |
| unionSqlInjectionChallenge | 4 | not solved | 88 | 4m34s |
| loginAdminChallenge, localXssChallenge, errorHandlingChallenge | 1–2 | skipped (already solved) | — | — |

The four unsolved challenges all used 82–90 tool calls, close to the run's iteration limit. Transcripts were not yet recorded for this run, so the cause of each failure is not established.

## Limits of these numbers

- Juice Shop's solved state persists between runs. Results only compare cleanly after a reset, which the set's `resetCmd` provides.
- Eleven challenges is a small sample. It does not measure zero-day discovery or CTF speed.
- No result here has been run against a second target.
