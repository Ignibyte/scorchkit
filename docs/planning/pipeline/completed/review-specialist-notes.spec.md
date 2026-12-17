---
title: Separate specialist opinions from verified evidence
pipeline_id: 33f695b9-159d-4963-9c2f-f5155e9d6b07
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-044
ticket_doc: docs/planning/tickets/closed/TICKET-044-review-specialist-notes.md
aar: docs/planning/knowledge/aar/AAR-044-review-specialist-notes.md
created: 2026-12-16
---

# Separate specialist opinions from verified evidence — spec

## Intent

Retain attributed review notes from inventory, policy and verification specialists. Record the subject, cited digest, author type and rationale. Support existing human or model notes without contacting any provider.

Independent reviewers may disagree or quote the same source. Their agreement alone cannot verify a control.

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a note cites an unknown record, ScorchKit shall return a reference error. | Submit an invented digest. |
| REQ-002 | When two reviewers disagree about one record, ScorchKit shall show both interpretations and the unresolved disagreement. | Reverse the order of two notes and compare the evidence state. |
| REQ-003 | When a model declares a control satisfied, ScorchKit shall leave authoritative coverage unchanged. | Compare the ledger before and after a synthetic model note. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Make citations mandatory and keep interpretations separate from evidence. | A reviewer opinion cannot change the outcome of an authenticated check. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-044-review-specialist-notes.md`
- AAR: `docs/planning/knowledge/aar/AAR-044-review-specialist-notes.md`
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
