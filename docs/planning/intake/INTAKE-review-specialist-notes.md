---
title: INTAKE-review-specialist-notes
status: candidate
created: 2026-12-16
ticket:
pipeline_spec:
---

# Separate specialist opinions from verified evidence

Part 4 of the [defensive review plan](INTAKE-evidence-review-coordinator.md#delivery-order).
Depends on [Evaluate recorded control results](INTAKE-review-control-evidence.md).

## Problem or opportunity

Independent reviewers may disagree or quote the same source. Their agreement alone cannot verify a control.

## Proposed outcome

Retain attributed review notes from inventory, policy and verification specialists. Record the subject, cited digest, author type and rationale. Support existing human or model notes without contacting any provider.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a note cites an unknown record, ScorchKit shall return a reference error. | Submit an invented digest. |
| REQ-002 | When two reviewers disagree about one record, ScorchKit shall show both interpretations and the unresolved disagreement. | Reverse the order of two notes and compare the evidence state. |
| REQ-003 | When a model declares a control satisfied, ScorchKit shall leave authoritative coverage unchanged. | Compare the ledger before and after a synthetic model note. |

## Scope notes

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.
