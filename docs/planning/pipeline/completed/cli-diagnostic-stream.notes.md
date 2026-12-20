---
title: Separate CLI tracing from command results — notes
pipeline_id: e737eedd-1d59-47a7-8611-bd74d2ed6dc5
---

# Separate CLI tracing from command results — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Use a deterministic filter on the individual process to expose the stream used for occasional warnings. Preserve the exact result bytes. Exercise an additional CLI family through an independent public process. Keep the child coverage environment intact and keep the test independent of the size of the shared fixture.
- The requested CI repair includes the observed second instance of malformed structured output. Keep private access unchanged and the separate Mac login open.

## Phase 2 — Design

- The application owns its tracing subscriber. Configure its writer once for all ordinary CLI runs. Leave the early worker entry point untouched. Preserve application result writers, explicit progress, verbosity, filtering and the error exit path. No new effects or authorization.
- Files include src/main.rs, tests/cli.rs, docs/guide/development.md and docs/planning/ROADMAP.md, changelog and planning records.
- Capture a failing read-only JSON list on a local PostgreSQL 16 instance with query diagnostics, then compare the ordinary, verbose and slow-read output after the change. Check an invalid identifier and both list contracts through built commands. Run the standard development and delivery checks, repeat after archive and inspect the fresh hosted results.

## Phase 3 — Implement

- Set the CLI tracing writer once, replacing the per-command and feature-specific exceptions. Verified the prior webhook test still passed while the read-only list test on a second database command failed before the change. Both now pass under query tracing. Documented the stream boundary in the development guide.
- Removed a raw stderr assertion dump in the adjacent integration test because the stream now includes database diagnostics. The exit and JSON assertions still apply. No command execution or provider behavior changed.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Both baseline and traced runs could inherit a caller-supplied logging filter. | Low | Removed RUST_LOG on the ordinary invocation. The test sets the explicit SQLx filter only for its diagnostic cases. Both list tests passed again. |
| 2 | Security | Database URLs were passed in child arguments as well as in the fixture environment. | Low | Use the inherited disposable database variable alone. No output dump on assertion failures. The CLI retains the same redaction, filters and error escaping. |
| 3 | Data integrity | The data writers and exit paths are unchanged. The complete stdout buffer must parse into an array and an invalid identifier must leave it empty. | Info | Verified output through read-only list commands in both families and compared the bytes in ordinary, verbose, debug and deliberately slow cases. |
| 4 | Simplicity | The single writer replaces a growing command and feature list. | Info | Reused the same public command test for both families, while keeping their separate names and failure messages. No router or special mode added. |

## Phase 4 — Validate

- Ran cargo test --locked --all-features -p scorchkit --test cli list_and_invalid_status_contract with a local PostgreSQL 16 instance. Exercised the built binaries against an empty disposable database with the normal filter, SQLx debug, additional verbosity, a malformed ID and a 2.3 second lock. Repeated both read-only lists with four concurrent processes.
- The second read-only contract failed before the fix. The slow read produced 410 bytes on stdout including a warning. After the change the same read returned just the three-byte JSON array with its newline. The warning appeared on stderr. Both public tests and 96 of 96 concurrent invocations passed, including 48 per family across three logging settings. No job was created and no webhook was delivered in that rehearsal.
- All 14 fast checks passed. The full delivery gate runs with a disposable PostgreSQL service before and after archival. Verify the receipt again after the push.
- Fast mode defers seven checks. The first hosted failure at cb8387c did not capture the unexpected bytes. Local reproduction confirms a cause of invalid CLI output, not the original warning contents. Private Rustal access remains unchanged and the separate Mac login remains open.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.16% line coverage. The transition checked the receipt.
- Updated the development guide, roadmap and changelog. The revised CLI did not change any role file, reader source or database behavior. Submitted AAR-086.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A warning or debug message could precede an otherwise valid result on stdout. | The default tracing writer used standard output. Feature-specific exceptions did not cover every command. | Set the diagnostic writer once at the CLI entry point and test results with both default and explicit filters. Capture stdout and stderr independently without dumping private diagnostics. | PR-scorchkit-cli-diagnostic-stream-001 |
