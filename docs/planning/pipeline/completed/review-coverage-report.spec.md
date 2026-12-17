---
title: Show decision history and unanswered control questions
pipeline_id: 82c9fe57-55c8-453d-9455-611f4f6881c4
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-047
ticket_doc: docs/planning/tickets/closed/TICKET-047-review-coverage-report.md
aar: docs/planning/knowledge/aar/AAR-047-review-coverage-report.md
created: 2026-12-16
---

# Show decision history and unanswered control questions — spec

## Intent

Produce a private, self-contained report and equivalent JSON. Trace each decision to the policy, input, observation, review and any later verification. Link back from replaced evidence to affected conclusions.

A single completion percentage hides unanswered questions and mixes workflow progress with product assurance.

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When three inventories are complete and a saved findings page is empty, ScorchKit shall show the three counts separately from unresolved security coverage. | Use a synthetic equivalent of the Lotline replay. |
| REQ-002 | When an artifact is superseded, ScorchKit shall identify the prior decisions that depended on its digest. | Replace one of two fixtures and compare both histories. |
| REQ-003 | When a report has contradictory evidence or missing proof, ScorchKit shall show the same gaps in HTML and JSON. | Compare control IDs, results, reasons and citations in both outputs. |
| REQ-004 | When a label contains untrusted markup, ScorchKit shall render it as inert text without loading remote assets. | Open a local fixture and verify zero external requests. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Render the same validated snapshot as static HTML or JSON. Keep inventory counts distinct from assurance and retire replaced evidence from current decisions. | Showing an obsolete signed pass as current or an inventory count as assurance would mislead the reader. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-047-review-coverage-report.md`
- AAR: `docs/planning/knowledge/aar/AAR-047-review-coverage-report.md`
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
