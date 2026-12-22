---
title: TICKET-106-blue-controls
status: done
ticket_number: 106
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-controls.md
pipeline_spec: docs/planning/pipeline/completed/blue-controls.spec.md
---

# Evaluate saved tenant, session and audit test results

## Summary

Expose existing BUILD, TENANT, SESSION and AUDIT criteria through the project. Reuse issuer, policy, artifact, source and withdrawal checks. Measure expected versus supplied cases and event completeness from saved test records. Support bounded, redacted summaries of existing test data where producer profiles are approved. Preserve distinct controls, accepted exclusions and conflicts.

## Why

The repository already evaluates saved control records. Bring those checks to the project and make missing cases visible to the responsible reviewer.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the current signed fixtures are evaluated, ScorchKit shall reproduce the formal result per declared control. | Replay the foundation cases and compare all four outcomes to the offline reader. |
| REQ-002 | When a required allowed or denied case is missing, a sign-out result is incomplete or an event lacks attribution, ScorchKit shall show the exact case gap. | Omit one required case at a time and confirm the suite-level success label has no effect. |
| REQ-003 | When an issuer is withdrawn or the revision differs, ScorchKit shall prevent that record from supporting a current pass. | Change one pin, then change one revision. Retain historical decisions and trace the dependency. |
| REQ-004 | When a control has an accepted exclusion, ScorchKit shall show its exact reason separately from verified results. | Compare valid and invalid exclusions plus a control that was never selected. |

## Scope

No live interaction with accounts, sessions or services. Unsigned CI summaries and approved excerpts can inform a review but cannot satisfy an issuer-bound control by themselves.

## Locked decisions

- Use the existing offline controls::review and its required cases, plan, producer and issuer rules. Select one control per question and one pinned input set for a formal round.
- Allow an optional control_policy in the accepted footprint, pinning the approved control plan, fixture mode, trusted issuer digest and revoked producer IDs. Bind source and build to this subject.
- Authorize each named role and manager on its exact question. Suppress raw fields and return case names, counts, linkage and citations. Keep an exclusion separate from verified proof.

## Recon

Read the original control reader, plan normalization, signed cases, input and replacement checks, evidence architecture, B06 issuer reuse, B11 selection and B04A grant rules. The local offline fixture reported a SESSION failure despite a passing summary, with verified TENANT, BUILD and AUDIT. Use the same decision code and the footprint approval and revision mechanism.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-controls.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Reproduced the four signed foundation outcomes through the local installed service, including the failed sign-out case. Exercised exclusions, withdrawn trust, mixed claims and restart. See [inspection and validation](../../pipeline/completed/blue-controls.notes.md).
