---
title: INTAKE-review-fix-independence
status: candidate
created: 2026-12-16
ticket:
pipeline_spec:
---

# Require independent evidence for remediation decisions

Part 6 of the [defensive review plan](INTAKE-evidence-review-coordinator.md#delivery-order).
Depends on [Preserve progress on stop](INTAKE-review-stop-records.md).

## Problem or opportunity

A consistent receipt can still lack independent confirmation. The saved finding reader already checks receipt structure.

## Proposed outcome

Add a separate verification decision for an existing case, changed revision and independently authenticated result. Keep the original provider status and all earlier decisions intact. Require a documented source of trust before accepting independent confirmation.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the change author also supplies the only approval, ScorchKit shall show that independent confirmation is missing. | Use matching reviewer and change-author identities. |
| REQ-002 | When a signed result refers to the wrong revision, ScorchKit shall reject it for that case. | Compare valid and mismatched synthetic attestations. |
| REQ-003 | When a later authenticated result contradicts a pass, ScorchKit shall reopen the decision while retaining both references. | Read back the full history after a failing follow-up. |

## Scope notes

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.
