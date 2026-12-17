---
title: TICKET-043-review-control-evidence
status: done
ticket_number: 043
type: feature
created: 2026-12-16
closed: 2026-12-16
intake: docs/planning/intake/INTAKE-review-control-evidence.md
pipeline_spec: docs/planning/pipeline/completed/review-control-evidence.spec.md
---

# Evaluate saved control tests against the declared policy

## Summary

Compare saved, structured test results to the exact policy criteria. Show reported pass, failure, conflicting evidence and missing evidence separately. Preserve the issuer and trust status.

## Why

A passing test summary may hide a skipped case or cover a different revision.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an authorization report includes only permitted cases, ScorchKit shall flag the absent denied-case evidence. | Compare incomplete and complete synthetic TENANT records. |
| REQ-002 | When a session test records a failed sign-out expectation, ScorchKit shall retain that failure despite a passing suite summary. | Replay a contradictory SESSION report. |
| REQ-003 | When a report belongs to another build, ScorchKit shall exclude it from the current decision. | Change only the BUILD digest. |
| REQ-004 | When a test is skipped or the issuer is unverified, ScorchKit shall preserve the verification gap. | Replay an unsigned record and a skipped AUDIT test. |

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Locked decisions

Require independently supplied public keys for verified results. A suite summary can never override a failed case.

## Recon

The digest-indexed records from 042 identify candidate evidence only. The 040 external claim rule requires an independent trust anchor. Preserve the 041 plan ID for existing documents.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-control-evidence.spec.md`

## Log

- 2026-12-16: opened.
