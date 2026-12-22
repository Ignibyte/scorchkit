---
title: TICKET-097-blue-ledger
status: done
ticket_number: 097
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-ledger.md
pipeline_spec: docs/planning/pipeline/completed/blue-ledger.spec.md
---

# Link project questions to evidence and resume interrupted work

## Summary

Bind each applicable question to a goal, criterion, policy, project subject and typed evidence. Project existing run and ledger history into a release view. Derive ready work from dependencies and remaining limits. Bound calls and duration, use stable ordering, preserve reasons for deferred work and resume from the accepted revision. Associate parent and child work with durable request IDs.

## Why

A finished inventory operation answers one narrow question. The manager also needs to know what remains open, why it stopped and whether another action would add information.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a check succeeds, ScorchKit shall advance only the question whose evidence and criterion match. | One valid inventory and three unexamined controls must leave three gaps. |
| REQ-002 | When a dependency or required input is absent, ScorchKit shall retain the specific blocked question. | Use missing, cyclic and wrong-project references. Reject malformed dependencies. |
| REQ-003 | When the same input yields no new admissible work or a limit is reached, ScorchKit shall stop with a durable reason. | Replay identical input, expire a deadline, exhaust a count and interrupt a running task. Confirm bounded attempts. |
| REQ-004 | When a second client resumes a stopped review, ScorchKit shall restore the accepted history without reissuing completed work. | Restart the worker and host, then replay the same event and a stale parent. |

## Scope

A ready item grants no permission. Imported claims and model text remain hints until the proper verifier resolves proof. Preserve existing run purposes and schemas.

## Locked decisions

- Keep a bounded append-only release history and derive the current frontier from accepted events.
- Reserve worker attempts against an immutable plan, prior revision and remaining shared allowance.
- Advance the exact matching criterion from validated local evidence only.

## Recon

Read the exploration ledger architecture, investigation purpose and advance rules, team history and completed B03 notes. Reuse the existing inventory Review, typed citations, verified worker outcomes and release transaction lock. Require exact producer, original occurrence, policy, subject and release. Preserve missing controls without synthesizing outcomes.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-ledger.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Verified four questions, one matching proof, three open controls and interrupted work on the ARM64 kit. See [inspection and validation](../../pipeline/completed/blue-ledger.notes.md).
