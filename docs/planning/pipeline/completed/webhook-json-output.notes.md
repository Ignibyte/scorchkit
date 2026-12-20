---
title: Keep webhook JSON separate from CLI diagnostics — notes
pipeline_id: 30383d14-c25d-4d89-853b-9a7c3cc9ca9d
---

# Keep webhook JSON separate from CLI diagnostics — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Parse unmodified output of the built program and check the error stream separately. Avoid global row-count assumptions on the shared test database. Limit any artificial delay to a private disposable instance. Keep coverage instrumentation in the child environment. Override only the trace filter on the individual invocation.
- The owner requested the CLI repair, qualification and private distribution preparation. The hosted Rustal access decision and OS account restrictions remain unchanged.

## Phase 2 — Design

- Use the existing structured-output path in the CLI subscriber. Select it for webhook commands only when storage is available. Preserve application data, DB calls, filtering, redaction, status codes and feature gates. No new capability, queue action or external effect.
- Files include src/main.rs, tests/cli.rs, docs/architecture/hooks.md and docs/planning/ROADMAP.md, changelog and planning records.
- Retain the default list assertion and exercise a verbose list and an invalid status with actual PostgreSQL query diagnostics. Reproduce the warning separately on loopback. Run the feature matrix, local development check, full validation before and after archive, and hosted tests on the exact revision.

## Phase 3 — Implement

- Routed tracing for the storage-gated webhook command to stderr with the existing formatter. Kept the ordinary JSON list test. Added a second list under SQLx debug and asserted empty stdout on invalid status. Documented the result and diagnostic streams.
- The CLI regression failed before the fix. On a private loopback database a 2.3 second table lock also reproduced the default warning. That timing-sensitive reproduction stays outside CI. The durable test enables query logs for its own subprocess only.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The query logger can report WARN for slow queries instead of DEBUG. Requiring the latter alone risked another timing dependency. | Low | Accepted either diagnostic level. Kept the full-output JSON parser, explicit exit status and empty failure stdout. Repeated the PostgreSQL test. |
| 2 | Security | The previous command assertion could echo a database URL and captured output if an assertion failed. | Low | Used captured outputs with boolean assertions and no raw dumps in this scenario. No permission, diagnostic filter, data path or credential change in the executable. |
| 3 | Data integrity | All webhook operations share the JSON output path. No serialized data, storage operation or worker transition changed. | Info | Verified ordinary, debug, verbose and slow reads against an empty disposable PostgreSQL database, then exercised the error path. No webhook delivery was initiated. |
| 4 | Simplicity | The CLI already routes selected structured commands to stderr for tracing. Feature coverage matches the storage guard. | Info | Used the existing routing branch and a single guarded command match. No new logger or general output change. |

## Phase 4 — Validate

- Ran cargo test --locked --all-features -p scorchkit --test cli test_cli_webhook_list_and_invalid_status_contract -- --exact with a disposable PostgreSQL 16 database. Exercised the real webhook list command normally, under SQLx query debug, using -vv, and under a 2.3 second local table lock. Exercised webhook status with an invalid ID. No deliveries or remote calls.
- The regression failed before the change. Under the normal filter, a slow read sent 339 bytes including a warning on stdout. After the fix each list returned only the empty array and newline, including the slow case. The warning was on stderr. Invalid status returned nonzero and zero stdout bytes. All 48 additional four-way concurrent list invocations produced strict JSON. The final public regression passed.
- The feature matrix and all 14 fast checks passed. Run the complete gate against an isolated PostgreSQL service before and after ticket archival, then verify the committed worktree receipt.
- Fast mode defers seven full checks. The separate hosted console still requires the private Rustal checkout. The scheduled runner did not capture the failed stdout contents, so the local reproduction proves the stream defect without attributing a particular database delay to the runner.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.16% line coverage. The transition checked the receipt.
- Updated the webhook stream contract and the roadmap. Recorded the previous Windows job result. Submitted AAR-084.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | An otherwise successful list response included a diagnostic before the JSON document. | Output coupling can remain hidden until a log level or query latency changes. | Test structured CLI output with tracing enabled. Parse the complete stdout document and verify diagnostics on stderr. | PR-scorchkit-webhook-json-output-001 |
