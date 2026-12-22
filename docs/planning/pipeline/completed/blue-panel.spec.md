---
title: Coordinate independent specialists and closing review
pipeline_id: 38d73ebe-8c71-4758-9c7b-f81b99484e1f
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-107
ticket_doc: docs/planning/tickets/closed/TICKET-107-blue-panel.md
aar: docs/planning/knowledge/aar/AAR-107-blue-panel.md
created: 2026-12-22
---

# Coordinate independent specialists and closing review — spec

## Intent

Package host-neutral role instructions and a project-local host adapter for manager, BUILD, TENANT, SESSION, AUDIT, CONFIG, evidence review and CLOSE. Map each role to its typed read or check, permitted excerpt and return contract. Reuse the formal four-control panel unchanged. Keep CONFIG and report interpretation as separate work with their own status. Reconcile additional requirements before declaring the broader review complete.

## Scope

Distinct sessions, pinned role and input, one recorded opinion per assignment, bounded concurrency and clear cancellation. No automatic provider pivot, invented reviewer, self-approval or tool inheritance. Tests must label simulated responses.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the manager opens an approved round, ScorchKit shall assign exactly the applicable questions and the minimum authorized tools. | Exercise a BUILD-only review and a full round. Verify tool call receipts, returned assignment IDs, input digests and distinct session identities. |
| REQ-002 | When a specialist is interrupted, refuses, times out or disputes another interpretation, ScorchKit shall preserve the distinct event and unresolved work. | Resume after a partial round. Reject duplicate, stale and wrong-role replies and retain the other accepted responses. |
| REQ-003 | When the formal panel has all required replies, ScorchKit shall issue a separate closing assignment to a distinct reviewer. | Attempt early closure and author reuse. Verify identical opinions do not multiply underlying evidence. |
| REQ-004 | When a supplementary requirement remains open, ScorchKit shall show the remaining gap outside the formal panel. | Complete all four controls with CONFIG pending. Compare offline and manager output and confirm no overall clearance. |
| REQ-005 | When a specialist delegates or returns a result, ScorchKit shall enforce B04A for the whole assignment lineage. | Try a nested reviewer, sibling substitution, stale completion and missing child event. Compare accepted receipts with the independent closing decision. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Reuse the unchanged formal panel coordinator on the pinned controls input. Atomically grant one project assignment per applicable control and a separate CLOSE only after all replies. | The offline panel already binds the round, evidence, exact skill digests, reviewer identities and sibling-stable assignment IDs. B04A owns authority, deadlines and shared spend. |
| 2 | Require a distinct declared session and private principal per formal seat. Preserve observed work, opinions and lifecycle gaps separately. | A declaration identifies the requested session, not proof of a live provider turn. No credentials or raw rationale enter the shared record. Keep interruption, timeout, refusal and dispute distinct. |
| 3 | Keep supplementary CONFIG and EVIDENCE outside formal coverage. Require both the panel return and an independent attestation over the final project snapshot. | Closing a formal round cannot override an open question, missing child, conflicting evidence or unresolved opinion. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-107-blue-panel.md`
- AAR: `docs/planning/knowledge/aar/AAR-107-blue-panel.md`
- [Specialist guide](../../../guide/specialist-review.md), [panel](../../../../src/controls/panel.rs), [B04A](../completed/blue-enforcement.notes.md) and [B12](../completed/blue-controls.notes.md).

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
