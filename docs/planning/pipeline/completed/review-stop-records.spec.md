---
title: Preserve unresolved questions when a review session stops
pipeline_id: a7728a2d-08d4-4bb2-b13f-00468051102d
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-045
ticket_doc: docs/planning/tickets/closed/TICKET-045-review-stop-records.md
aar: docs/planning/knowledge/aar/AAR-045-review-stop-records.md
created: 2026-12-16
---

# Preserve unresolved questions when a review session stops — spec

## Intent

Capture end-of-review, interruption and timeout notices as auditable checkpoints. Show the unresolved questions and explicit reason. This is a recording boundary only. No automatic re-prompting, agent creation or resumption.

A conversation can finish while evidence is missing. A duplicate notification can distort the timeline.

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a review ends with a missing citation, ScorchKit shall retain the unresolved question in the saved checkpoint. | End a synthetic review without the citation and reopen it read-only. |
| REQ-002 | When the same stop notice arrives twice, ScorchKit shall retain only one checkpoint. | Replay the notice after a process restart. |
| REQ-003 | When the operator interrupts a review, ScorchKit shall preserve the last accepted revision without issuing further work. | Inspect the local event history after an interruption fixture. |
| REQ-004 | When a host omits a stop notice, ScorchKit shall leave the incomplete review visibly unfinished. | Reopen a fixture after an abrupt exit. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Record one terminal checkpoint per supplied review snapshot. Treat missing notices as unfinished. | An ended conversation cannot establish completed control coverage. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-045-review-stop-records.md`
- AAR: `docs/planning/knowledge/aar/AAR-045-review-stop-records.md`
- Architecture references include [control reviews](../../../guide/control-reviews.md) and [coverage](../../../architecture/exploration-ledger.md).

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
