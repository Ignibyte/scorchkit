---
title: TICKET-098-blue-enforcement
status: done
ticket_number: 098
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-enforcement.md
pipeline_spec: docs/planning/pipeline/completed/blue-enforcement.spec.md
---

# Enforce review assignments for every agent and subagent across Codex, Claude Code and OMP

## Summary

ScorchKit owns every decision to start a managed review action, accept a
result, advance an assignment or close a review. Run the same checks in the
service for project CLI, MCP, direct service calls and supported host adapters.
Keep provider details outside the core rules. Publish the decision, reason,
remaining requirements and next permitted step in a consistent format.

### Lifecycle

| Moment | What ScorchKit enforces |
|---|---|
| Open or resume | Resolve the authenticated project, principal, review, plan revision, active policy, outstanding assignments and remaining limits. Reject stale or foreign context. |
| Delegate | Record the parent, child, approved role, question, evidence references, allowed actions, completion criteria and limits. Constrain each descendant to the intersection of its own grant and its ancestors' remaining authority. |
| Request a check | Verify the live assignment and step dependencies before work starts. Reserve the attempt against the shared budget. A visible tool, local prompt or callback cannot grant access. |
| Return a result | Validate the worker receipt, source, input and current revision. Store the measurement separately from commentary. A late or mismatched result cannot advance a superseded assignment. |
| Child ends | Validate the required deliverable before marking that assignment complete. Keep the parent open. A child exit, a successful process code and a claim of completion are insufficient. |
| Parent ends | Permit a pause or an end with named gaps. Require all applicable evidence, assignments and independent closing conditions before a successful completion. Keep the formal control outcome separate from completion of the work. |
| Interrupt, revoke or resume | Stop new work under the affected authority, reconcile outstanding attempts and retain pending evidence. Resume only authorized unfinished steps. Replayed callbacks never consume additional budget or create duplicate proof. |

### Host contract

Use project-local adapters for Codex, Claude Code and OMP. Verify supported
events for the installed version, effective configuration and trust before
claiming integration. Each adapter may refresh approved context, request a
decision and report lifecycle events. Supply children with only their own
assignment. A callback is an observation. Derive actor identity and authority
from the authenticated service context, never from labels in a callback.

If a host provides no suitable hook, require the same explicit service check
at the operation boundary. If the caller cannot be bound to an assignment,
deny protected work with a reason. A missing stop event leaves the assignment
pending until explicit reconciliation or expiry. Do not start another model
turn automatically. Preserve the [local checkpoint safeguards](../../../SECURITY.md#local-review-callback-boundary).

This governs ScorchKit operations and decisions. A host can still end a chat
or use unrelated local facilities. Those actions cannot satisfy the review.
Host-wide process isolation and unrelated shell activity are outside this ticket.

## Why

An agent can skip a step, start a child with the wrong context or finish a turn
without answering its question. Every route into a ScorchKit review must reach
the same decision even when hooks are missing. The approved plan, assignment,
evidence and persisted state determine whether work can proceed.

The [existing callback](../../guide/control-reviews.md#connect-host-stop-events)
records an armed session's end, interruption and child observations. The
[OMP extension](../../../integrations/project/template/.omp/extensions/scorchkit.ts)
supplies cached context to the interactive manager. The [defense example](../../../integrations/defense/example.py)
registers a local MCP server. None of these establishes that a child completed
its assignment. The [earlier rehearsal](../pipeline/completed/review-stop-records.notes.md)
demonstrated that a session can end with missing proof and a dispute.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an agent opens a review, ScorchKit shall bind its permitted actions to the current authenticated project, plan and assignment. | Repeat with an old plan, a foreign project and an unbound caller. Verify denial before protected reads or writes. |
| REQ-002 | When an agent delegates work, ScorchKit shall restrict the child to its authorized subset of the parent assignment. | Exercise a manager, two siblings and a grandchild. Reject sibling evidence access, role changes, expanding permissions and delegation beyond the limit. |
| REQ-003 | When a caller requests a protected step, ScorchKit shall enforce the same prerequisites through every supported entry point. | Replay identical valid and out-of-order requests via CLI, MCP and direct service calls with all host hooks disabled. Compare decisions and side effects. |
| REQ-004 | When two descendants compete for the last allowed attempt, ScorchKit shall admit at most one. | Race two clients, retry the accepted request and verify one reservation and one execution. |
| REQ-005 | When a result arrives, ScorchKit shall advance only its matching current assignment on admissible evidence. | Compare a valid receipt with altered, expired, duplicate, wrong-input and wrong-assignment receipts. |
| REQ-006 | When a child finishes without its required deliverable, ScorchKit shall keep the assignment unresolved. | Send child-stop, success text and a zero exit status without evidence. Confirm none closes the parent. |
| REQ-007 | When the manager attempts premature closure, ScorchKit shall identify each unmet requirement and withhold successful completion. | Omit a required reply, independent closing review or proof. Confirm an explicit end with gaps remains possible. |
| REQ-008 | When a host disconnects or interrupts work, ScorchKit shall preserve the last accepted state for authenticated recovery. | Interrupt before and after submission, lose a callback and resume from another authorized host. Check completed work and limits survive. |
| REQ-009 | When an assignment is revoked, expires or is reassigned, ScorchKit shall invalidate the prior authority for all affected descendants. | Revoke the parent during a check, then attempt another start and a late completion from its child. |
| REQ-010 | When an adapter replays or misorders lifecycle events, ScorchKit shall preserve a single consistent history. | Deliver duplicated events and conflicting terminal notices across restart. Verify unchanged source counts and distinct rejection reasons. |
| REQ-011 | When a host lacks a trusted lifecycle adapter, ScorchKit shall report the missing integration and retain mandatory service checks. | Disable or alter each adapter and replay the direct no-hook client. Reject unverifiable actions and retain pending work. |
| REQ-012 | When enforcement decides an action, ScorchKit shall emit an attributable, redacted audit record. | Match request, parent, assignment, revision, outcome and reason across hosts. Check that fixture secrets, raw text and private paths are absent. |

## Scope

Use [host readiness](../../architecture/host-readiness.md), the [callback reader](../../../src/cli/controls/host.rs),
the [panel contract](../../../src/controls/panel.rs) and existing ledger rules.
Preserve historical replay and the separation of formal outcomes from opinions.
Use a synthetic manager and child for foundational tests before the full B13
roster exists. Exercise each real client separately, including a no-hook client.
Record tested versions, observed events, missing events, reason codes and
persisted state. A simulated event is insufficient to qualify a host.

## Locked decisions

- Make the Rust service authoritative for managed review access and completion across CLI, MCP, direct calls and adapters.
- Bind each participant to a private local assignment credential, exact project, review, frozen plan and live ancestors.
- Reserve from the existing worker and review limits and require a receipt-backed reply and an independent closing assignment.

## Recon

Read host readiness, the callback reader, panel contract, OMP extension, control review notes, and the B04 public rehearsal. Reuse the existing fixed worker and project transaction. Local client preflight found Codex 0.179.0, Claude Code 2.1.355 and OMP 19.8.4. Distinguish a real client connecting from observed trusted lifecycle hooks. Missing events retain mandatory service checks.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-enforcement.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Verified the no-hook hierarchy and real Codex, Claude Code and OMP client connections with a fictional ARM64 project. See [inspection and validation](../../pipeline/completed/blue-enforcement.notes.md).
