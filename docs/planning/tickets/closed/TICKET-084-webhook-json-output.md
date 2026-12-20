---
title: TICKET-084-webhook-json-output
status: done
ticket_number: 084
type: bug
created: 2026-12-20
closed: 2026-12-20
intake:
pipeline_spec: docs/planning/pipeline/completed/webhook-json-output.spec.md
---

# Keep webhook JSON separate from CLI diagnostics

## Summary

Reserve standard output for the single webhook JSON document. Send database and other tracing diagnostics to standard error without suppressing them.

## Why

The scheduled coverage job at 7e8903b failed to decode webhook list JSON. On an isolated PostgreSQL 16 instance an ordinary slow read emitted a warning before the array. Debug logging reproduced the same failure without waiting for a slow query.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a webhook command succeeds with database tracing enabled, the CLI shall emit exactly one JSON document on stdout. | Run the real list command with the default filter and SQLx diagnostics. Parse all bytes as one JSON array. |
| REQ-002 | When a webhook command emits diagnostics, tracing shall remain visible on stderr, including during a slow read. | Capture both streams with debug logging and repeat a slow list against a private PostgreSQL fixture with the ordinary filter. |
| REQ-003 | When a webhook delivery ID is malformed, the CLI shall fail with a diagnostic on stderr and empty stdout. | Run status with a malformed UUID under database tracing and require nonzero exit, empty stdout and the original error. |

## Scope

- Include CLI stream selection for the storage webhook command, public CLI regression coverage and operator guidance.
- Exclude Changes to delivery, stored events, retry behavior, authorization, SQL logging levels, unrelated CLI output, access grants and any target interaction.

## Locked decisions

- Select the diagnostic stream once in the CLI entry point. Cover the entire webhook command family. Keep normal JSON decoding strict and error output visible. All four webhook actions already print structured data through the same boundary. Logs depend on timing and verbosity. Mixing them with results corrupts otherwise successful responses.

## Recon

- Parse unmodified output of the built program and check the error stream separately.
- Avoid global row-count assumptions on the shared test database. Limit any artificial delay to a private disposable instance.
- Keep coverage instrumentation in the child environment. Override only the trace filter on the individual invocation.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/webhook-json-output.spec.md`

## Log

- 2026-12-20: opened.
