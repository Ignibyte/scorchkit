---
title: INTAKE-review-coverage-report
status: candidate
created: 2026-12-16
ticket:
pipeline_spec:
---

# Show decision history and unanswered control questions

Part 7 of the [defensive review plan](INTAKE-evidence-review-coordinator.md#delivery-order).
Depends on [Check remediation evidence independently](INTAKE-review-fix-independence.md).

## Problem or opportunity

A single completion percentage hides unanswered questions and mixes workflow progress with product assurance.

## Proposed outcome

Produce a private, self-contained report and equivalent JSON. Trace each decision to the policy, input, observation, review and any later verification. Link back from replaced evidence to affected conclusions.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When three inventories are complete and a saved findings page is empty, ScorchKit shall show the three counts separately from unresolved security coverage. | Use a synthetic equivalent of the Lotline replay. |
| REQ-002 | When an artifact is superseded, ScorchKit shall identify the prior decisions that depended on its digest. | Replace one of two fixtures and compare both histories. |
| REQ-003 | When a report has contradictory evidence or missing proof, ScorchKit shall show the same gaps in HTML and JSON. | Compare control IDs, results, reasons and citations in both outputs. |
| REQ-004 | When a label contains untrusted markup, ScorchKit shall render it as inert text without loading remote assets. | Open a local fixture and verify zero external requests. |

## Scope notes

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.
