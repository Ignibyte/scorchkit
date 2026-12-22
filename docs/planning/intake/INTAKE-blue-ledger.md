---
title: INTAKE-blue-ledger
status: promoted
created: 2026-12-21
ticket: TICKET-097
pipeline_spec: docs/planning/pipeline/completed/blue-ledger.spec.md
---

# Link project questions to evidence and resume interrupted work

**B04** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Core maintainer

Depends on [B01](../tickets/closed/TICKET-094-blue-footprint.md), [B03](../tickets/closed/TICKET-096-blue-worker.md).

## Problem or opportunity

A finished inventory operation answers one narrow question. The manager also needs to know what remains open, why it stopped and whether another action would add information.

## Proposed outcome

Bind each applicable question to a goal, criterion, policy, project subject and typed evidence. Project existing run and ledger history into a release view. Derive ready work from dependencies and remaining limits. Bound calls and duration, use stable ordering, preserve reasons for deferred work and resume from the accepted revision. Associate parent and child work with durable request IDs.

Reuse or review [exploration.rs](../../../crates/scorchkit-core/src/exploration.rs) · [run.rs](../../../crates/scorchkit-core/src/exploration/run.rs) · [history.rs](../../../src/team/service/reviews/history.rs) · [exploration-ledger.md](../../../docs/architecture/exploration-ledger.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a check succeeds, ScorchKit shall advance only the question whose evidence and criterion match. | One valid inventory and three unexamined controls must leave three gaps. |
| REQ-002 | When a dependency or required input is absent, ScorchKit shall retain the specific blocked question. | Use missing, cyclic and wrong-project references. Reject malformed dependencies. |
| REQ-003 | When the same input yields no new admissible work or a limit is reached, ScorchKit shall stop with a durable reason. | Replay identical input, expire a deadline, exhaust a count and interrupt a running task. Confirm bounded attempts. |
| REQ-004 | When a second client resumes a stopped review, ScorchKit shall restore the accepted history without reissuing completed work. | Restart the worker and host, then replay the same event and a stale parent. |

## Scope notes

A ready item grants no permission. Imported claims and model text remain hints until the proper verifier resolves proof. Preserve existing run purposes and schemas.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B04A](../tickets/closed/TICKET-098-blue-enforcement.md).
