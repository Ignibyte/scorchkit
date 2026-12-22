---
title: INTAKE-blue-configuration
status: promoted
created: 2026-12-21
ticket: TICKET-104
pipeline_spec: docs/planning/pipeline/completed/blue-configuration.spec.md
---

# Compare saved deployment metadata with approved policy

**B10** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Configuration reviewer

Depends on [B03](../tickets/closed/TICKET-096-blue-worker.md), [B04](../tickets/closed/TICKET-097-blue-ledger.md), [B05](../tickets/closed/TICKET-099-blue-manager.md).

## Problem or opportunity

A declared setting and a saved observation may describe different environments. The team needs to know whether the supplied evidence matches its own policy.

## Proposed outcome

Add a CONFIG role and deterministic comparisons for owner-defined expectations. Use a strict projection of saved header metadata, declared settings, environment, deployment and capture time. Compare approved keys and normalized values with documented handling of case and repeats. Keep policy, declared intent and observed state separate. Start with typed rules and evaluate OPA only if existing rules are insufficient.

Reuse or review [inputs.rs](../../../src/controls/inputs.rs) · [lineage.rs](../../../src/controls/lineage.rs) · [control-reviews.md](../../../docs/guide/control-reviews.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a current record matches its baseline, ScorchKit shall record the exact deployment and policy question satisfied. | Compare a fixed expectation to two synthetic response classes. Close only the class with evidence. |
| REQ-002 | When a required field differs or is missing, ScorchKit shall identify the precise mismatch or unknown state. | Try case variations, ambiguous duplicates, explicit absence and incomplete capture. |
| REQ-003 | When a deployment or policy changes, ScorchKit shall mark dependent comparisons stale. | Replay an otherwise identical record from staging against production and repeat after a policy update. |
| REQ-004 | When intent and observation disagree, ScorchKit shall preserve both citations and the next owner. | Compare a declared setting to conflicting saved metadata without automatically changing the service. |

## Scope notes

Use saved, sanitized metadata only. No URL input, live HTTP, cookie or credential values, arbitrary policy programs or evaluation of unknown headers. Keep this supplementary to the four formal controls.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B11](../tickets/closed/TICKET-105-blue-certificates.md).
