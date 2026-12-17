---
title: INTAKE-review-stop-records
status: candidate
created: 2026-12-16
ticket:
pipeline_spec:
---

# Preserve unresolved questions when a review session stops

Part 5 of the [defensive review plan](INTAKE-evidence-review-coordinator.md#delivery-order).
Depends on [Keep reviewer opinions separate](INTAKE-review-specialist-notes.md).

## Problem or opportunity

A conversation can finish while evidence is missing. A duplicate notification can distort the timeline.

## Proposed outcome

Capture end-of-review, interruption and timeout notices as auditable checkpoints. Show the unresolved questions and explicit reason. This is a recording boundary only. No automatic re-prompting, agent creation or resumption.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a review ends with a missing citation, ScorchKit shall retain the unresolved question in the saved checkpoint. | End a synthetic review without the citation and reopen it read-only. |
| REQ-002 | When the same stop notice arrives twice, ScorchKit shall retain only one checkpoint. | Replay the notice after a process restart. |
| REQ-003 | When the operator interrupts a review, ScorchKit shall preserve the last accepted revision without issuing further work. | Inspect the local event history after an interruption fixture. |
| REQ-004 | When a host omits a stop notice, ScorchKit shall leave the incomplete review visibly unfinished. | Reopen a fixture after an abrupt exit. |

## Scope notes

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.
