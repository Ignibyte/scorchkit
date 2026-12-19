---
title: INTAKE-coordinated-review
status: candidate
created: 2026-12-17
ticket:
pipeline_spec:
---

# Coordinate saved reviews, capture host stops and reconcile Daybreak history

> This proposal predates the [OMP panel](../../guide/omp.md). The current
> integration supports synthetic review only. Proposed features below
> describe separate engine or host work.

## Problem or opportunity

A saved control report still needs a reproducible next decision, a trusted host callback and a clear distinction between missing scan history and empty findings.

## Proposed outcome

Coordinate a bounded defensive review of saved evidence, record opt-in host stops across processes, reconcile read-only Daybreak history and demonstrate the workflow on retained Lotline records.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When given a review, ScorchKit shall derive the same ordered work and next decision regardless of input order. | Reverse declarations and compare the inventory, cases and unresolved controls. |
| REQ-002 | When a pinned host session ends or is interrupted, ScorchKit shall replay one durable notice on the matching snapshot only. | Run distinct processes for registration, callback, duplicate, conflicting and stale replay. |
| REQ-003 | When a child stops, ScorchKit shall preserve the open parent and ignore host message text. | Replay SubagentStop and inspect the saved record and response. |
| REQ-004 | When a host supplies Daybreak history, ScorchKit shall distinguish complete, absent and unfinished runs at the pinned revision and reject incomplete or mismatched pages. | Exercise empty, foreign, pending, partial and completed synthetic results. |
| REQ-005 | When reviewing retained Lotline results, ScorchKit shall separate cited control observations from verified results and provider history. | Compare JSON to the private rendered report and record coverage limits. |
| REQ-006 | When a host state path is unsafe or outside the registered session, ScorchKit shall refuse writes. | Test unarmed, symlink, permission and wrong-session calls in disposable directories. |

## Scope notes

- In scope are the review engine, project-local host integration, read-only provider handoff, integration checks and private evidence review.
- Exclude scanner execution, agent dispatch, automatic continuation, global configuration changes, provider writes, source modifications in Lotline and publishing.
