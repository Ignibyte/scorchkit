---
title: Evaluate saved tenant, session and audit test results
pipeline_id: bda4cb55-5845-4b90-b456-552f4b7ef8a0
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-106
ticket_doc: docs/planning/tickets/closed/TICKET-106-blue-controls.md
aar: docs/planning/knowledge/aar/AAR-106-blue-controls.md
created: 2026-12-22
---

# Evaluate saved tenant, session and audit test results — spec

## Intent

Expose existing BUILD, TENANT, SESSION and AUDIT criteria through the project. Reuse issuer, policy, artifact, source and withdrawal checks. Measure expected versus supplied cases and event completeness from saved test records. Support bounded, redacted summaries of existing test data where producer profiles are approved. Preserve distinct controls, accepted exclusions and conflicts.

## Scope

No live interaction with accounts, sessions or services. Unsigned CI summaries and approved excerpts can inform a review but cannot satisfy an issuer-bound control by themselves.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the current signed fixtures are evaluated, ScorchKit shall reproduce the formal result per declared control. | Replay the foundation cases and compare all four outcomes to the offline reader. |
| REQ-002 | When a required allowed or denied case is missing, a sign-out result is incomplete or an event lacks attribution, ScorchKit shall show the exact case gap. | Omit one required case at a time and confirm the suite-level success label has no effect. |
| REQ-003 | When an issuer is withdrawn or the revision differs, ScorchKit shall prevent that record from supporting a current pass. | Change one pin, then change one revision. Retain historical decisions and trace the dependency. |
| REQ-004 | When a control has an accepted exclusion, ScorchKit shall show its exact reason separately from verified results. | Compare valid and invalid exclusions plus a control that was never selected. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the existing offline controls::review and its required cases, plan, producer and issuer rules. Select one control per question and one pinned input set for a formal round. | Reusing the original adjudicator preserves failure precedence, exclusions, incomplete suites, conflicts, producer withdrawal and evidence identity. No live tenant, session or event operation. |
| 2 | Allow an optional control_policy in the accepted footprint, pinning the approved control plan, fixture mode, trusted issuer digest and revoked producer IDs. Bind source and build to this subject. | A changed or withdrawn key requires a new approved footprint. Its revision invalidates prior answers without mutating evidence. An absent policy or unknown link leaves a gap. Existing declarations keep their identity. |
| 3 | Authorize each named role and manager on its exact question. Suppress raw fields and return case names, counts, linkage and citations. Keep an exclusion separate from verified proof. | A signed pass alone does not settle unrelated work. Do not merge partial runs into assurance or broaden the original document profile. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-106-blue-controls.md`
- AAR: `docs/planning/knowledge/aar/AAR-106-blue-controls.md`
- [Control reviews](../../../guide/control-reviews.md), [attribution](../../../architecture/review-evidence.md), [B06](../completed/blue-build.notes.md) and [B11](../completed/blue-certificates.notes.md).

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
