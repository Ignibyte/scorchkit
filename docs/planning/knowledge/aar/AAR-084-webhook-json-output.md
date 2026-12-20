---
aar: AAR-084-webhook-json-output
ticket: TICKET-084
pipeline: webhook-json-output
status: submitted
opened: 2026-12-20
submitted: 2026-12-20
effectiveness: 5
---

# AAR-084 — Keep webhook JSON separate from CLI diagnostics

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-process-output-contract-001 | Ticket 001 | Parse unmodified output of the built program and check the error stream separately. |
| PR-scorchkit-shared-db-fixture-recovery-001 | Ticket 021 | Avoid global row-count assumptions on the shared test database. Limit any artificial delay to a private disposable instance. |
| PR-scorchkit-cli-profile-001 | Ticket 040 | Keep coverage instrumentation in the child environment. Override only the trace filter on the individual invocation. |

## What happened

The scheduled coverage job at 7e8903b received invalid JSON from a successful webhook list command. Reproduced this with query tracing and with a slow read from a private PostgreSQL 16 service at the normal log level. Routed webhook diagnostics through the existing stderr formatter. Kept all JSON and error handling intact.

## Novel findings

A successful database operation may still produce warnings. An isolated slow query demonstrated this at default verbosity. Enabling the query log on only the child process provides a deterministic regression without a timer or a global database lock.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | An otherwise successful list response included a diagnostic before the JSON document. | CLI coverage at 7e8903b and a separate slow-query rehearsal |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-webhook-json-output-001 | Test structured CLI output with tracing enabled. Parse the complete stdout document and verify diagnostics on stderr. | Output coupling can remain hidden until a log level or query latency changes. |

## Effectiveness

The regression failed before the fix. The same process test passed afterward. A separate four-way concurrent exercise returned 48 complete arrays. A failed status command kept stdout empty. No delivery or retry behavior changed.
