---
title: INTAKE-review-input-coverage
status: candidate
created: 2026-12-16
ticket:
pipeline_spec:
---

# Explain which retained inputs can answer each review question

Part 2 of the [defensive review plan](INTAKE-evidence-review-coordinator.md#delivery-order).
Depends on TICKET-041.

## Problem or opportunity

A reviewer needs a reason for each match or gap, including when source is unavailable.

## Proposed outcome

For each required question, display the input type, digest, compatible reader and reason for accepting or declining the supplied record.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a project has no source but supplies an SPDX file, ScorchKit shall retain the source gap alongside the supported inventory question. | Use an SPDX fixture and check both rows. |
| REQ-002 | When two inputs share a name but have different digests, ScorchKit shall keep their identities separate. | Compare two synthetic lockfiles with the same filename. |
| REQ-003 | When a report has no supported reader, ScorchKit shall return an unsupported-format reason without launching a tool. | Supply an unsupported report naming an installed executable and verify zero launches. |

## Scope notes

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.
