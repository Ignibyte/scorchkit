---
title: Separate CLI tracing from command results
pipeline_id: e737eedd-1d59-47a7-8611-bd74d2ed6dc5
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-086
ticket_doc: docs/planning/tickets/closed/TICKET-086-cli-diagnostic-stream.md
aar: docs/planning/knowledge/aar/AAR-086-cli-diagnostic-stream.md
created: 2026-12-20
---

# Separate CLI tracing from command results — spec

## Intent

Keep tracing diagnostics on standard error across the CLI so that standard output contains only the requested result.

## Scope

- Include The application's tracing destination, regression coverage through read-only local database results and operator documentation.
- Exclude Command dispatch, network behavior, database schema, persisted results, log levels, secret handling, model access and new capabilities.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator reads a database list with query tracing enabled, the CLI shall return a single JSON document on stdout and keep diagnostic events on stderr. | Run the built CLI with an isolated PostgreSQL fixture and parse the unmodified list bytes at both ordinary and debug levels. |
| REQ-002 | When the CLI encounters a slow read, the warning shall remain visible only on stderr. | Hold a short database lock on a disposable empty table. Check both streams and the exit status of a read-only list. |
| REQ-003 | When a read fails before producing a result, the CLI shall leave stdout empty and retain the failure on stderr. | Use a deliberately invalid identifier with query diagnostics enabled. Confirm existing error semantics and the webhook regression. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Set the subscriber writer once and keep every existing filter, formatter and command result producer. Retain strict parsing of the entire output. | Diagnostic destination is a property of the CLI, independent of the subcommand. Maintaining a second inventory of structured commands already missed an output path. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-086-cli-diagnostic-stream.md`
- AAR: `docs/planning/knowledge/aar/AAR-086-cli-diagnostic-stream.md`
- Architecture: docs/architecture/workspace.md, docs/architecture/hooks.md, src/main.rs, docs/guide/development.md and tests/cli.rs

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
