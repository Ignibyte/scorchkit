---
title: INTAKE-review-control-evidence
status: candidate
created: 2026-12-16
ticket:
pipeline_spec:
---

# Evaluate saved control tests against the declared policy

Part 3 of the [defensive review plan](INTAKE-evidence-review-coordinator.md#delivery-order).
Depends on [Match evidence to questions](INTAKE-review-input-coverage.md).

## Problem or opportunity

A passing test summary may hide a skipped case or cover a different revision.

## Proposed outcome

Compare saved, structured test results to the exact policy criteria. Show reported pass, failure, conflicting evidence and missing evidence separately. Preserve the issuer and trust status.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an authorization report includes only permitted cases, ScorchKit shall flag the absent denied-case evidence. | Compare incomplete and complete synthetic TENANT records. |
| REQ-002 | When a session test records a failed sign-out expectation, ScorchKit shall retain that failure despite a passing suite summary. | Replay a contradictory SESSION report. |
| REQ-003 | When a report belongs to another build, ScorchKit shall exclude it from the current decision. | Change only the BUILD digest. |
| REQ-004 | When a test is skipped or the issuer is unverified, ScorchKit shall preserve the verification gap. | Replay an unsigned record and a skipped AUDIT test. |

## Scope notes

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.
