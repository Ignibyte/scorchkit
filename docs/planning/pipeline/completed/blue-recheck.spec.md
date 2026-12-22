---
title: Verify corrections and reopen affected decisions
pipeline_id: 6358a3e7-8a34-4f2a-a839-cadda0ea0017
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-108
ticket_doc: docs/planning/tickets/closed/TICKET-108-blue-recheck.md
aar: docs/planning/knowledge/aar/AAR-108-blue-recheck.md
created: 2026-12-22
---

# Verify corrections and reopen affected decisions — spec

## Intent

Record the previous decision, change owner, rationale, affected components, policy and follow-up evidence for each changed part. Use the existing repair history and independent verification. Acknowledge a bounded exception with a reason, responsible owner and expiry. Preserve the original observation and every subsequent decision.

## Scope

Use existing test results and explicit operator decisions. Do not apply or publish unsolicited changes. No evidence mutation, silent expiration extension or implicit approval.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a new release is registered, ScorchKit shall reassess the claims affected by changed dependencies. | Change only a configuration, then only a build, then remove a link. Compare stale, unchanged and unknown results. |
| REQ-002 | When a change has two independently verifiable parts, ScorchKit shall keep the remaining part open after the first passes. | Replay the two-part repair with a missing part, a self-asserted receipt, two verified receipts and a subsequent contradiction. |
| REQ-003 | When a closed claim receives fresh contradictory evidence, ScorchKit shall reopen only that claim with its history intact. | Use one new observation and one repeated explanation. Reject a reopening that solely recycles old proof. |
| REQ-004 | When an exception reaches expiry, ScorchKit shall return the affected decision for review. | Move the recorded clock beyond expiry and compare old and new snapshots. Keep acceptance distinct from proof. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the original scoped repair reader for a single selected case and fix revision, pinned to the approved plan, issuer, repair scope and current subject. | It already checks changes, parent order, original report, author independence, part membership, signatures, times and sticky contradictory outcomes. |
| 2 | Advance an append-only decision history only from its latest approved reference with new evidence for the selected case. Compare dependency impact at authenticated read time. | A repeated explanation cannot supersede proof. A later contradiction invalidates reliance while preserving the original observation and unaffected parts. A configuration change need not invalidate a build fact. |
| 3 | Record one bounded, explicit manager exception against a current open assessment with a reason, owner and absolute expiry. Keep it distinct from proof. | The server clock determines the current state. Never extend an acknowledgment or clear a failed question automatically. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-108-blue-recheck.md`
- AAR: `docs/planning/knowledge/aar/AAR-108-blue-recheck.md`
- [Foundation rehearsal](../../../guide/foundation-rehearsal.md), [repair reader](../../../../src/controls/remediation/repair.rs), [B12](../completed/blue-controls.notes.md) and [B13](../completed/blue-panel.notes.md).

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
