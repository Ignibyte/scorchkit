---
title: INTAKE-investigation-transitions
status: candidate
created: 2026-12-05
ticket:
pipeline_spec:
---

# Enforce investigation review transitions

## Dependency and purpose

Durable investigation history. The ledger validates a snapshot. The service must decide which transition a managed bot may commit against the current revision.

## Acceptance

| ID | Requirement | Verification |
|---|---|---|
| REQ-001 | When an agent requests a transition, ScorchKit shall check the current state and required evidence before committing it. | Exercise each legal transition and its skip, stale-revision, and missing-evidence cases through the service. Check that denied requests leave the state intact. |
| REQ-002 | When a result is insufficient or references the wrong source revision, ScorchKit shall record the gap and allow a reasoned return to work selection within the same goal. | Use a mismatched local report and verify the original result, detour reason, and follow-up remain visible. |
| REQ-003 | When a run closes or is interrupted, ScorchKit shall preserve which completion criteria were satisfied and which remain open. | Contrast zero findings from completed checks with skipped checks and an interrupted attempt. Reopen a closed question only with the required new evidence. |

[Delivery order](../ROADMAP.md#remaining-investigation-tickets) · [Shared workflow contract](INTAKE-investigation-workflow.md)
