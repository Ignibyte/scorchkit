---
title: Check a defensive Daybreak reading against a saved review
pipeline_id: 054fd1a0-233c-4be4-91c3-2da4f58f3aba
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-066
ticket_doc: docs/planning/tickets/closed/TICKET-066-blue-rehearsal.md
aar: docs/planning/knowledge/aar/AAR-066-blue-rehearsal.md
created: 2026-12-19
---

# Check a defensive Daybreak reading against a saved review — spec

## Intent

Compare an opt-in, text-only Daybreak reading of two fictional saved reviews with the independent CLI result.

## Scope

- Include a synthetic before and after comparison, dated observations, repeatable checks and explicit limits.
- Exclude live project data, formal approvals, model routing, target operations and changes to runtime configuration.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the rehearsal is recorded, the guide shall distinguish account discovery, the requested model and observed output. | Compare the separate advisory and model catalog with a completed request or a documented failure. |
| REQ-002 | When an analyst repeats the saved example, the record shall identify the exact source totals, decisions, open cases and verification limits. | Compare both original CLI reports and their replays with the bounded answer. |
| REQ-003 | When an answer conflicts with the reader, the example shall keep the original record authoritative. | Check deliberately changed summaries against the reference and compare the original bytes again. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep the model outside the offline reader. | The CLI owns evidence and replay. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-066-blue-rehearsal.md`
- AAR: `docs/planning/knowledge/aar/AAR-066-blue-rehearsal.md`
- Architecture: docs/architecture/model-analysis.md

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
