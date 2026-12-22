---
title: TICKET-108-blue-recheck
status: done
ticket_number: 108
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-recheck.md
pipeline_spec: docs/planning/pipeline/completed/blue-recheck.spec.md
---

# Verify corrections and reopen affected decisions

## Summary

Record the previous decision, change owner, rationale, affected components, policy and follow-up evidence for each changed part. Use the existing repair history and independent verification. Acknowledge a bounded exception with a reason, responsible owner and expiry. Preserve the original observation and every subsequent decision.

## Why

A new commit or a reviewer claiming a fix can hide a stale or partially verified decision.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a new release is registered, ScorchKit shall reassess the claims affected by changed dependencies. | Change only a configuration, then only a build, then remove a link. Compare stale, unchanged and unknown results. |
| REQ-002 | When a change has two independently verifiable parts, ScorchKit shall keep the remaining part open after the first passes. | Replay the two-part repair with a missing part, a self-asserted receipt, two verified receipts and a subsequent contradiction. |
| REQ-003 | When a closed claim receives fresh contradictory evidence, ScorchKit shall reopen only that claim with its history intact. | Use one new observation and one repeated explanation. Reject a reopening that solely recycles old proof. |
| REQ-004 | When an exception reaches expiry, ScorchKit shall return the affected decision for review. | Move the recorded clock beyond expiry and compare old and new snapshots. Keep acceptance distinct from proof. |

## Scope

Use existing test results and explicit operator decisions. Do not apply or publish unsolicited changes. No evidence mutation, silent expiration extension or implicit approval.

## Locked decisions

- Use the original scoped repair reader for a single selected case and fix revision, pinned to the approved plan, issuer, repair scope and current subject.
- Advance an append-only decision history only from its latest approved reference with new evidence for the selected case. Compare dependency impact at authenticated read time.
- Record one bounded, explicit manager exception against a current open assessment with a reason, owner and absolute expiry. Keep it distinct from proof.

## Recon

Read the foundation retest, repair guide, signed part and lineage rules, B12 selection, prior B13 closure and B04A guarded read history. Reuse the complete original evaluator and its fixture contract. A reviewed source and the later fix revision are different inputs. Retain the prior checkpoint while updating reliance on the changed claim.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-recheck.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Retested a two-part fictional correction, reopened one part after closure and distinguished an expired exception from proof. See [inspection and validation](../../pipeline/completed/blue-recheck.notes.md).
