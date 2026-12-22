---
title: INTAKE-blue-recheck
status: promoted
created: 2026-12-21
ticket: TICKET-108
pipeline_spec: docs/planning/pipeline/completed/blue-recheck.spec.md
---

# Verify corrections and reopen affected decisions

**B14** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Remediation maintainer

Depends on [B04](../tickets/closed/TICKET-097-blue-ledger.md), [B12](../tickets/closed/TICKET-106-blue-controls.md), [B13](../tickets/closed/TICKET-107-blue-panel.md).

## Problem or opportunity

A new commit or a reviewer claiming a fix can hide a stale or partially verified decision.

## Proposed outcome

Record the previous decision, change owner, rationale, affected components, policy and follow-up evidence for each changed part. Use the existing repair history and independent verification. Acknowledge a bounded exception with a reason, responsible owner and expiry. Preserve the original observation and every subsequent decision.

Reuse or review [remediation.rs](../../../src/controls/remediation.rs) · [repair.rs](../../../src/controls/remediation/repair.rs) · [remediation.json](../../../tests/fixtures/controls/remediation.json) · [foundation-rehearsal.md](../../../docs/guide/foundation-rehearsal.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a new release is registered, ScorchKit shall reassess the claims affected by changed dependencies. | Change only a configuration, then only a build, then remove a link. Compare stale, unchanged and unknown results. |
| REQ-002 | When a change has two independently verifiable parts, ScorchKit shall keep the remaining part open after the first passes. | Replay the two-part repair with a missing part, a self-asserted receipt, two verified receipts and a subsequent contradiction. |
| REQ-003 | When a closed claim receives fresh contradictory evidence, ScorchKit shall reopen only that claim with its history intact. | Use one new observation and one repeated explanation. Reject a reopening that solely recycles old proof. |
| REQ-004 | When an exception reaches expiry, ScorchKit shall return the affected decision for review. | Move the recorded clock beyond expiry and compare old and new snapshots. Keep acceptance distinct from proof. |

## Scope notes

Use existing test results and explicit operator decisions. Do not apply or publish unsolicited changes. No evidence mutation, silent expiration extension or implicit approval.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B15](../tickets/closed/TICKET-109-blue-status.md).
