---
title: INTAKE-blue-controls
status: promoted
created: 2026-12-21
ticket: TICKET-106
pipeline_spec: docs/planning/pipeline/completed/blue-controls.spec.md
---

# Evaluate saved tenant, session and audit test results

**B12** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Control evidence maintainer

Depends on [B04](../tickets/closed/TICKET-097-blue-ledger.md), [B05](../tickets/closed/TICKET-099-blue-manager.md), [B06](../tickets/closed/TICKET-100-blue-build.md).

## Problem or opportunity

The repository already evaluates saved control records. Bring those checks to the project and make missing cases visible to the responsible reviewer.

## Proposed outcome

Expose existing BUILD, TENANT, SESSION and AUDIT criteria through the project. Reuse issuer, policy, artifact, source and withdrawal checks. Measure expected versus supplied cases and event completeness from saved test records. Support bounded, redacted summaries of existing test data where producer profiles are approved. Preserve distinct controls, accepted exclusions and conflicts.

Reuse or review [controls.rs](../../../src/controls.rs) · [evidence.rs](../../../src/controls/evidence.rs) · [inputs.rs](../../../src/controls/inputs.rs) · [cases.json](../../../tests/fixtures/controls/cases.json) · [control-reviews.md](../../../docs/guide/control-reviews.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the current signed fixtures are evaluated, ScorchKit shall reproduce the formal result per declared control. | Replay the foundation cases and compare all four outcomes to the offline reader. |
| REQ-002 | When a required allowed or denied case is missing, a sign-out result is incomplete or an event lacks attribution, ScorchKit shall show the exact case gap. | Omit one required case at a time and confirm the suite-level success label has no effect. |
| REQ-003 | When an issuer is withdrawn or the revision differs, ScorchKit shall prevent that record from supporting a current pass. | Change one pin, then change one revision. Retain historical decisions and trace the dependency. |
| REQ-004 | When a control has an accepted exclusion, ScorchKit shall show its exact reason separately from verified results. | Compare valid and invalid exclusions plus a control that was never selected. |

## Scope notes

No live interaction with accounts, sessions or services. Unsigned CI summaries and approved excerpts can inform a review but cannot satisfy an issuer-bound control by themselves.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B13](../tickets/closed/TICKET-107-blue-panel.md).
