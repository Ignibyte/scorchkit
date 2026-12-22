---
title: INTAKE-blue-build
status: promoted
created: 2026-12-21
ticket: TICKET-100
pipeline_spec: docs/planning/pipeline/completed/blue-build.spec.md
---

# Explain package metadata gaps and verify build identity

**B06** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · BUILD reviewer and runtime maintainer

Depends on [B03](../tickets/closed/TICKET-096-blue-worker.md), [B04](../tickets/closed/TICKET-097-blue-ledger.md), [B05](../tickets/closed/TICKET-099-blue-manager.md).

## Problem or opportunity

A missing checksum count mixes local components and registry entries. BUILD should be able to explain the distinction with evidence for the declared build.

## Proposed outcome

Compare an operator-supplied workspace manifest or exported Cargo metadata and lockfile against the expected revision. Match exact name, version and source identity, distinguish local, registry and unresolved cases, and retain the original field counts. Require a distinct build record before associating an inventory with a release. Keep local paths out of the brief.

Reuse or review [main.rs](../../../integrations/defense/src/main.rs) · [inventory.rs](../../../src/team/service/reviews/inventory.rs) · [inputs.rs](../../../src/controls/inputs.rs) · [SKILL.md](../../../.agents/skills/scorchkit-review-build/SKILL.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a supplied workspace matches a local checksum exception, ScorchKit shall explain that exception separately from the aggregate count. | Reproduce the 606 entries, 589 checksums and 17 matching local names and versions on the pinned sample or an equivalent synthetic fixture. |
| REQ-002 | When a name is ambiguous or a version, source or revision differs, ScorchKit shall leave that exception unresolved. | Compare colliding names, different versions, a sourced dependency and missing workspace evidence. |
| REQ-003 | When a release lacks authenticated provenance, ScorchKit shall leave the BUILD decision open. | Supply a complete inventory without a build record, then a wrong-build record and a valid independent fixture. |
| REQ-004 | When the manager requests a summary, ScorchKit shall return only the approved aggregates and citations. | Include private-path and label canaries. Check stored events, model brief and terminal output. |

## Scope notes

Use supplied data only. Do not run package scripts, build code or trust a self-declared checksum. Apply no Cargo-specific exception to npm, CycloneDX or SPDX.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B07](../tickets/closed/TICKET-101-blue-sbom.md).
