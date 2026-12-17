---
title: Coordinate saved reviews, capture host stops and reconcile Daybreak history
pipeline_id: 4a85dd25-a5be-4215-9422-4ae20b46d501
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-048
ticket_doc: docs/planning/tickets/closed/TICKET-048-coordinated-review.md
aar: docs/planning/knowledge/aar/AAR-048-coordinated-review.md
created: 2026-12-17
---

# Coordinate saved reviews, capture host stops and reconcile Daybreak history — spec

## Intent

Coordinate a bounded defensive review of saved evidence, record opt-in host stops across processes, reconcile read-only Daybreak history and demonstrate the workflow on retained Lotline records.

A saved control report still needs a reproducible next decision, a trusted host callback and a clear distinction between missing scan history and empty findings.

## Scope

- In scope are the review engine, project-local Codex integration, read-only provider handoff, integration checks and private evidence review.
- Exclude scanner execution, agent dispatch, automatic continuation, global configuration changes, provider writes, source modifications in Lotline and publishing.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When given a review, ScorchKit shall derive the same ordered work and next decision regardless of input order. | Reverse declarations and compare the inventory, cases and unresolved controls. |
| REQ-002 | When a pinned host session ends or is interrupted, ScorchKit shall replay one durable notice on the matching snapshot only. | Run distinct processes for registration, callback, duplicate, conflicting and stale replay. |
| REQ-003 | When a child stops, ScorchKit shall preserve the open parent and ignore host message text. | Replay SubagentStop and inspect the saved record and response. |
| REQ-004 | When a host supplies Daybreak history, ScorchKit shall distinguish complete, absent and unfinished runs at the pinned revision and reject incomplete or mismatched pages. | Exercise empty, foreign, pending, partial and completed synthetic results. |
| REQ-005 | When reviewing retained Lotline results, ScorchKit shall separate cited control observations from verified results and provider history. | Compare JSON to the private rendered report and record coverage limits. |
| REQ-006 | When a host state path is unsafe or outside the registered session, ScorchKit shall refuse writes. | Test unarmed, symlink, permission and wrong-session calls in disposable directories. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use a single review lifecycle with an ordered, read-only coordinator, receiver for normalized provider records and explicit session pins. Keep credentials with the connected host. | Host events cannot supply evidence, change scope or convert an empty page into a verified control. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-048-coordinated-review.md`
- AAR: `docs/planning/knowledge/aar/AAR-048-coordinated-review.md`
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
