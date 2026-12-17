---
title: Explain which retained inputs can answer each review question
pipeline_id: 2670ce37-46ac-4950-9acd-813b39b790cc
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-042
ticket_doc: docs/planning/tickets/closed/TICKET-042-review-input-coverage.md
aar: docs/planning/knowledge/aar/AAR-042-review-input-coverage.md
created: 2026-12-16
---

# Explain which retained inputs can answer each review question — spec

## Intent

For each required question, display the input type, digest, compatible reader and reason for accepting or declining the supplied record.

A reviewer needs a reason for each match or gap, including when source is unavailable.

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a project has no source but supplies an SPDX file, ScorchKit shall retain the source gap alongside the supported inventory question. | Use an SPDX fixture and check both rows. |
| REQ-002 | When two inputs share a name but have different digests, ScorchKit shall keep their identities separate. | Compare two synthetic lockfiles with the same filename. |
| REQ-003 | When a report has no supported reader, ScorchKit shall return an unsupported-format reason without launching a tool. | Supply an unsupported report naming an installed executable and verify zero launches. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Retain separate source and inventory availability plus a match for each applicable control. | File names are neither identities nor capabilities. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-042-review-input-coverage.md`
- AAR: `docs/planning/knowledge/aar/AAR-042-review-input-coverage.md`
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
