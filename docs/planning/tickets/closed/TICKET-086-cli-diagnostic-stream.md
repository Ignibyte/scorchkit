---
title: TICKET-086-cli-diagnostic-stream
status: done
ticket_number: 086
type: bug
created: 2026-12-20
closed: 2026-12-20
intake:
pipeline_spec: docs/planning/pipeline/completed/cli-diagnostic-stream.spec.md
---

# Separate CLI tracing from command results

## Summary

Keep tracing diagnostics on standard error across the CLI so that standard output contains only the requested result.

## Why

The hosted PostgreSQL run at cb8387c passed the webhook regression, but a second decoder rejected the first character of a command result. Coverage passed on the same revision. The subscriber still defaults to stdout for commands outside a feature-dependent list.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator reads a database list with query tracing enabled, the CLI shall return a single JSON document on stdout and keep diagnostic events on stderr. | Run the built CLI with an isolated PostgreSQL fixture and parse the unmodified list bytes at both ordinary and debug levels. |
| REQ-002 | When the CLI encounters a slow read, the warning shall remain visible only on stderr. | Hold a short database lock on a disposable empty table. Check both streams and the exit status of a read-only list. |
| REQ-003 | When a read fails before producing a result, the CLI shall leave stdout empty and retain the failure on stderr. | Use a deliberately invalid identifier with query diagnostics enabled. Confirm existing error semantics and the webhook regression. |

## Scope

- Include The application's tracing destination, regression coverage through read-only local database results and operator documentation.
- Exclude Command dispatch, network behavior, database schema, persisted results, log levels, secret handling, model access and new capabilities.

## Locked decisions

- Set the subscriber writer once and keep every existing filter, formatter and command result producer. Retain strict parsing of the entire output. Diagnostic destination is a property of the CLI, independent of the subcommand. Maintaining a second inventory of structured commands already missed an output path.

## Recon

- Use a deterministic filter on the individual process to expose the stream used for occasional warnings.
- Preserve the exact result bytes. Exercise an additional CLI family through an independent public process.
- Keep the child coverage environment intact and keep the test independent of the size of the shared fixture.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/cli-diagnostic-stream.spec.md`

## Log

- 2026-12-20: opened.
