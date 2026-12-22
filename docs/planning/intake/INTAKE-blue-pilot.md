---
title: INTAKE-blue-pilot
status: promoted
created: 2026-12-21
ticket: TICKET-112
pipeline_spec: docs/planning/pipeline/completed/blue-pilot.spec.md
---

# Verify an approved UCSOS pilot and record rollout decisions

**B18** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Product owner and release maintainer

Depends on [B17](../tickets/closed/TICKET-111-blue-acceptance.md).

## Problem or opportunity

Software acceptance on fictional records cannot answer questions about the actual UCSOS application or authorize distribution.

## Proposed outcome

Run a private, separately approved, read-only pilot using supplied UCSOS release records. Bind the exact source revision, build, environment, policy, issuers, retention and permitted recipients. Capture a before and after decision on a genuine approved change if available. Report deployment readiness, Blue host status, unresolved coverage and the operator's rollout decision separately.

Reuse or review [private-baseline.md](../../../docs/guide/private-baseline.md) · [control-reviews.md](../../../docs/guide/control-reviews.md) · [README.md](../../../integrations/project/distribution/README.md) · [SECURITY.md](../../../SECURITY.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator has not confirmed an exact private evidence set, ScorchKit shall leave the pilot pending with its prerequisites listed. | Use an incomplete pilot request. Verify it reads no private inputs. |
| REQ-002 | When approved records have been reviewed, ScorchKit shall return a private report of established facts and open questions for that release. | Reopen the review and compare citations and evidence ownership. Require the product owner to confirm the scope and residual gaps. |
| REQ-003 | When no independent post-change receipt exists, ScorchKit shall retain an unresolved verification decision. | Contrast missing, stale and matching receipts. Never substitute synthetic records for product proof. |
| REQ-004 | When a rollout is considered, ScorchKit shall record separate decisions for local use, live manager support and distribution. | Review version pins, platform results, data retention, restore rehearsal and applicable authorizations. A hold must explain the exact evidence needed to resume. |

## Scope notes

No automatic collection, live target interaction, model submission, repository or package publishing, or real installation change. Keep all product data out of source control. A rollout requires its own explicit authorization, backup and rollback point.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). The pilot report must record which release claims are supported and which remain on hold.

## Readiness decision

[TICKET-112](../tickets/closed/TICKET-112-blue-pilot.md) completed the
offline handoff and synthetic verification. The actual review remains
pending under REQ-001. No UCSOS release, genuine change or deployment
decision has been verified. See the [owner procedure](../../guide/pilot-readiness.md)
for the required evidence and the independent rollout decisions.
