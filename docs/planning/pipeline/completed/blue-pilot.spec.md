---
title: Verify an approved UCSOS pilot and record rollout decisions
pipeline_id: 3ad46667-a778-4bed-b6bf-9d7f74845aea
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-112
ticket_doc: docs/planning/tickets/closed/TICKET-112-blue-pilot.md
aar: docs/planning/knowledge/aar/AAR-112-blue-pilot.md
created: 2026-12-22
---

# Verify an approved UCSOS pilot and record rollout decisions — spec

## Intent

Run a private, separately approved, read-only pilot using supplied UCSOS release records. Bind the exact source revision, build, environment, policy, issuers, retention and permitted recipients. Capture a before and after decision on a genuine approved change if available. Report deployment readiness, Blue host status, unresolved coverage and the operator's rollout decision separately.

## Scope

No automatic collection, live target interaction, model submission, repository or package publishing, or real installation change. Keep all product data out of source control. A rollout requires its own explicit authorization, backup and rollback point.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator has not confirmed an exact private evidence set, ScorchKit shall leave the pilot pending with its prerequisites listed. | Use an incomplete pilot request. Verify it reads no private inputs. |
| REQ-002 | When approved records have been reviewed, ScorchKit shall return a private report of established facts and open questions for that release. | Reopen the review and compare citations and evidence ownership. Require the product owner to confirm the scope and residual gaps. |
| REQ-003 | When no independent post-change receipt exists, ScorchKit shall retain an unresolved verification decision. | Contrast missing, stale and matching receipts. Never substitute synthetic records for product proof. |
| REQ-004 | When a rollout is considered, ScorchKit shall record separate decisions for local use, live manager support and distribution. | Review version pins, platform results, data retention, restore rehearsal and applicable authorizations. A hold must explain the exact evidence needed to resume. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Ship a read-only review-pilot command beside review-controls in the operator CLI. Withhold all evidence reads without separate signed approval for the exact input digest, purpose and expiry. | The product owner has authorized readiness work only. Missing approval must return a usable pending handoff without consuming stdin or reading paths. Use the existing offline issuer verifier and standard library verification only. |
| 2 | Reuse the existing controls and scoped remediation reader for one pinned release and one optional prior repair history. Keep fixture mode explicit, bind the issuer and subject and require separate owner confirmation of the precise private report. | A previous report, stale fix revision, conversational opinion or synthetic check cannot authorize a product conclusion. Preserve input identity, citation ownership and remaining questions on replay. |
| 3 | Keep rollout decisions separate from evidence review. Record the native ARM64 fictional rehearsal, backup boundary and exact holds on operator use, live manager, product change and publication. Keep the B16 archive immutable. | Neither a matching signature nor the B17 acceptance results authorize a deployment, model submission, publication or private product trial. No real project data or owner key is supplied. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-112-blue-pilot.md`
- AAR: `docs/planning/knowledge/aar/AAR-112-blue-pilot.md`
- [Private baseline](../../../guide/private-baseline.md), [controls](../../../guide/control-reviews.md), [evidence](../../../architecture/review-evidence.md), [B14](../completed/blue-recheck.notes.md) and [B17](../completed/blue-acceptance.notes.md).

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
