---
title: Keep webhook JSON separate from CLI diagnostics
pipeline_id: 30383d14-c25d-4d89-853b-9a7c3cc9ca9d
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-084
ticket_doc: docs/planning/tickets/closed/TICKET-084-webhook-json-output.md
aar: docs/planning/knowledge/aar/AAR-084-webhook-json-output.md
created: 2026-12-20
---

# Keep webhook JSON separate from CLI diagnostics — spec

## Intent

Reserve standard output for the single webhook JSON document. Send database and other tracing diagnostics to standard error without suppressing them.

## Scope

- Include CLI stream selection for the storage webhook command, public CLI regression coverage and operator guidance.
- Exclude Changes to delivery, stored events, retry behavior, authorization, SQL logging levels, unrelated CLI output, access grants and any target interaction.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a webhook command succeeds with database tracing enabled, the CLI shall emit exactly one JSON document on stdout. | Run the real list command with the default filter and SQLx diagnostics. Parse all bytes as one JSON array. |
| REQ-002 | When a webhook command emits diagnostics, tracing shall remain visible on stderr, including during a slow read. | Capture both streams with debug logging and repeat a slow list against a private PostgreSQL fixture with the ordinary filter. |
| REQ-003 | When a webhook delivery ID is malformed, the CLI shall fail with a diagnostic on stderr and empty stdout. | Run status with a malformed UUID under database tracing and require nonzero exit, empty stdout and the original error. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Select the diagnostic stream once in the CLI entry point. Cover the entire webhook command family. Keep normal JSON decoding strict and error output visible. | All four webhook actions already print structured data through the same boundary. Logs depend on timing and verbosity. Mixing them with results corrupts otherwise successful responses. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-084-webhook-json-output.md`
- AAR: `docs/planning/knowledge/aar/AAR-084-webhook-json-output.md`
- Architecture: docs/architecture/hooks.md, docs/architecture/workspace.md, SECURITY.md, src/main.rs and src/cli/webhook.rs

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
