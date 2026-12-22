---
title: Link project questions to evidence and resume interrupted work
pipeline_id: e33619e1-9aa0-4a3b-a606-94d277cf40bc
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-097
ticket_doc: docs/planning/tickets/closed/TICKET-097-blue-ledger.md
aar: docs/planning/knowledge/aar/AAR-097-blue-ledger.md
created: 2026-12-22
---

# Link project questions to evidence and resume interrupted work — spec

## Intent

Bind each applicable question to a goal, criterion, policy, project subject and typed evidence. Project existing run and ledger history into a release view. Derive ready work from dependencies and remaining limits. Bound calls and duration, use stable ordering, preserve reasons for deferred work and resume from the accepted revision. Associate parent and child work with durable request IDs.

## Scope

A ready item grants no permission. Imported claims and model text remain hints until the proper verifier resolves proof. Preserve existing run purposes and schemas.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a check succeeds, ScorchKit shall advance only the question whose evidence and criterion match. | One valid inventory and three unexamined controls must leave three gaps. |
| REQ-002 | When a dependency or required input is absent, ScorchKit shall retain the specific blocked question. | Use missing, cyclic and wrong-project references. Reject malformed dependencies. |
| REQ-003 | When the same input yields no new admissible work or a limit is reached, ScorchKit shall stop with a durable reason. | Replay identical input, expire a deadline, exhaust a count and interrupt a running task. Confirm bounded attempts. |
| REQ-004 | When a second client resumes a stopped review, ScorchKit shall restore the accepted history without reissuing completed work. | Restart the worker and host, then replay the same event and a stale parent. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep a bounded append-only release history and derive the current frontier from accepted events. | Preserve the original investigation types and never let a ready question grant execution. |
| 2 | Reserve worker attempts against an immutable plan, prior revision and remaining shared allowance. | Only fresh eligible work can spend a call. Keep interrupted work visible and prevent repeated execution. |
| 3 | Advance the exact matching criterion from validated local evidence only. | A count cannot answer an unexamined control. Imported history and commentary carry no measurement authority. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-097-blue-ledger.md`
- AAR: `docs/planning/knowledge/aar/AAR-097-blue-ledger.md`
- [Exploration ledger](../../../architecture/exploration-ledger.md) and [worker acceptance](../completed/blue-worker.notes.md).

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
