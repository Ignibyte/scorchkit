---
title: INTAKE-investigation-run-purpose
status: candidate
created: 2026-12-05
ticket:
pipeline_spec:
---

# Bind each investigation run to a primary goal and permission limits

## Dependency and purpose

TICKET-036. A ledger can contain several questions and goals. A managed run needs an authoritative record of the one task it was opened to perform.

The Rust binding is implemented in 036. The host must still resolve and authorize the recorded target and revision, enforce the run limits, and retrieve the binding from trusted storage. [Run document](../../architecture/exploration-ledger.md#bind-a-task-to-a-saved-ledger)

## Acceptance

| ID | Requirement | Verification |
|---|---|---|
| REQ-001 | When a host opens a managed run, ScorchKit shall bind the stable run ID to a primary ledger goal, completion criteria, engagement, target and revision where applicable, and the allowed capabilities and effects. | Start two runs with similar goals and different revisions. Reopen by ID and check the exact binding. |
| REQ-002 | When a request reaches the run, ScorchKit shall require its state and purpose to admit the action and its current engagement to permit the target, capability and effect. | Use an engagement granting both source and runtime work. Deny a runtime request in a SAST-only run before any external call. Repeat after restart and after revoking a formerly available grant. |
| REQ-003 | When a proposed change widens the purpose or authority, ScorchKit shall retain the original run and record the follow-up as a request for a separately authorized linked run. | Compare the original objective and permission record before and after the request. Verify an ungranted follow-up cannot start. |

[Delivery order](../ROADMAP.md#remaining-investigation-tickets) · [Shared workflow contract](INTAKE-investigation-workflow.md)
