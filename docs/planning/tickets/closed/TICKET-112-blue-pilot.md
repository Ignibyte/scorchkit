---
title: TICKET-112-blue-pilot
status: done
ticket_number: 112
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-pilot.md
pipeline_spec: docs/planning/pipeline/completed/blue-pilot.spec.md
---

# Verify an approved UCSOS pilot and record rollout decisions

## Summary

Run a private, separately approved, read-only pilot using supplied UCSOS release records. Bind the exact source revision, build, environment, policy, issuers, retention and permitted recipients. Capture a before and after decision on a genuine approved change if available. Report deployment readiness, Blue host status, unresolved coverage and the operator's rollout decision separately.

## Why

Software acceptance on fictional records cannot answer questions about the actual UCSOS application or authorize distribution.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator has not confirmed an exact private evidence set, ScorchKit shall leave the pilot pending with its prerequisites listed. | Use an incomplete pilot request. Verify it reads no private inputs. |
| REQ-002 | When approved records have been reviewed, ScorchKit shall return a private report of established facts and open questions for that release. | Reopen the review and compare citations and evidence ownership. Require the product owner to confirm the scope and residual gaps. |
| REQ-003 | When no independent post-change receipt exists, ScorchKit shall retain an unresolved verification decision. | Contrast missing, stale and matching receipts. Never substitute synthetic records for product proof. |
| REQ-004 | When a rollout is considered, ScorchKit shall record separate decisions for local use, live manager support and distribution. | Review version pins, platform results, data retention, restore rehearsal and applicable authorizations. A hold must explain the exact evidence needed to resume. |

## Scope

No automatic collection, live target interaction, model submission, repository or package publishing, or real installation change. Keep all product data out of source control. A rollout requires its own explicit authorization, backup and rollback point.

## Locked decisions

- Ship a read-only review-pilot command beside review-controls in the operator CLI. Withhold all evidence reads without separate signed approval for the exact input digest, purpose and expiry.
- Reuse the existing controls and scoped remediation reader for one pinned release and one optional prior repair history. Keep fixture mode explicit, bind the issuer and subject and require separate owner confirmation of the precise private report.
- Keep rollout decisions separate from evidence review. Record the native ARM64 fictional rehearsal, backup boundary and exact holds on operator use, live manager, product change and publication. Keep the B16 archive immutable.

## Recon

Read the private baseline and control guides, release trust procedure, current authorization policy, offline control reader, signed repair scope, B17 acceptance and host readiness evidence. The existing reader verifies the issuer, plan and correction history. Reuse it behind a separate passive input boundary with aggregate output. Exercise both approval states with synthetic data and leave the real pilot pending.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-pilot.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Completed B18 readiness with a pending private handoff and separate holds on local deployment, live management and distribution. No actual UCSOS assessment was authorized or performed. See [inspection and validation](../../pipeline/completed/blue-pilot.notes.md).
