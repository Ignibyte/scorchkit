---
title: Define measurable control goals for offline evidence reviews
pipeline_id: 3d128fa8-79d1-48e2-ac38-93818fc39fb5
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-041
ticket_doc: docs/planning/tickets/closed/TICKET-041-defensive-review-goals.md
aar: docs/planning/knowledge/aar/AAR-041-defensive-review-goals.md
created: 2026-12-16
---

# Define measurable control goals for offline evidence reviews — spec

## Intent

Define a versioned set of security questions before reviewing evidence.
Given a confirmed project description and policy, produce a deterministic
list of required controls, expected results and acceptable evidence for
one project and revision. Show unknowns explicitly. The first deliverable
is an offline plan that a reviewer can inspect without a model.

The retained Lotline example has three completed inventory reviews and
an empty Daybreak export. Those facts answer inventory questions only.
A reviewer needs to see what remains unanswered even when every supplied
file was accepted.

## Scope

- In scope are a provider-neutral contract, a bounded local preview, a
  synthetic policy and public-interface integration scenarios.
- Outside scope are session orchestration, model calls, tool execution,
  target contact, credentials, automatic discovery and changes to Lotline.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reviewer supplies an approved purpose and policy, ScorchKit shall list each required control with its stable ID, expected outcome and acceptable proof. | Compare a synthetic project against the four expected rows below. |
| REQ-002 | When project identity, policy version, engagement or revision is absent, ScorchKit shall return a specific missing-context result without issuing a valid plan. | Omit each required field in turn. |
| REQ-003 | When only a URL is supplied, ScorchKit shall identify missing context without contacting the URL. | Assert zero requests at an in-process loopback fixture. |
| REQ-004 | When the input order changes, ScorchKit shall return the same canonical plan identity. | Reverse policy rows, compare digests, then change the revision and require a different digest. |
| REQ-005 | When source or test evidence is absent, ScorchKit shall preserve every required question as unexamined. | Compare the plan with no inputs, three inventories and an empty saved findings page. |
| REQ-006 | When two declarations reuse a control ID with different criteria, ScorchKit shall reject the ambiguous policy. | Pass contradictory synthetic policy rows and check the diagnostic. |

### Synthetic acceptance fixture

These are example policy requirements for a fictional multi-tenant service.
They make no claims about Lotline. This ticket declares criteria only.

| Control | Required outcome | Evidence to request later |
|---|---|---|
| TENANT | A user sees only records their tenant policy permits. | Revision-matched authorization test report covering allowed and denied cases. |
| SESSION | A signed-out session no longer authorizes protected actions. | Recorded session lifecycle test with the expected and observed outcomes. |
| AUDIT | Each designated administrative change produces an attributable audit event without secret values. | Redacted event contract test and completeness result. |
| BUILD | The component inventory belongs to the approved release artifact. | Build provenance tying an inventory digest to the release digest. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Fix the question set before examining inputs. | Missing evidence cannot erase a required control. |
| 2 | Keep the preview offline and independent of models. | A plan grants no authority to act. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-041-defensive-review-goals.md`
- AAR: `docs/planning/knowledge/aar/AAR-041-defensive-review-goals.md`
- Architecture references include the [exploration ledger](../../../architecture/exploration-ledger.md) and [coordinator intake](../../intake/INTAKE-evidence-review-coordinator.md).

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
