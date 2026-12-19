---
title: Keep missing controls visible when a saved review is empty
pipeline_id: fc685d60-4014-4002-9a85-600e85f33d36
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-069
ticket_doc: docs/planning/tickets/closed/TICKET-069-saved-reconciliation.md
aar: docs/planning/knowledge/aar/AAR-069-saved-reconciliation.md
created: 2026-12-19
---

# Keep missing controls visible when a saved review is empty — spec

## Intent

Reconcile the retained private review, terminal checkpoint and any available case history in a new private result. Demonstrate the limits of an empty export.

## Scope

- Include offline comparison of saved inputs and original reports, a private decision summary and a repeatable public example.
- Exclude case identifiers or personal data in Git, new target activity, changes to evidence, external provider access and unverified sign-off.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an import has zero rows and no visible history, the report shall keep missing control coverage visible. | Compare the empty fixture, workflow status, terminal state and open control count. |
| REQ-002 | When a retained review is replayed, the private report shall distinguish source status, independent proof and any repair decisions. | Compare the original and replayed snapshots against their retained pins. |
| REQ-003 | When no real receipt is available, the guide shall identify the unresolved prerequisite for closure. | Verify that an example with an empty source cannot establish a case result or a verified control. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Report gaps in the evidence instead of creating a fictitious passing case. | An empty export cannot prove that a check ran. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-069-saved-reconciliation.md`
- AAR: `docs/planning/knowledge/aar/AAR-069-saved-reconciliation.md`
- Architecture: docs/architecture/review-evidence.md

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
