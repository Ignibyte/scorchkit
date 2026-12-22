---
title: INTAKE-blue-sbom
status: promoted
created: 2026-12-21
ticket: TICKET-101
pipeline_spec: docs/planning/pipeline/completed/blue-sbom.spec.md
---

# Generate and validate offline software inventories

**B07** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Inventory maintainer

Depends on [B03](../tickets/closed/TICKET-096-blue-worker.md), [B06](../tickets/closed/TICKET-100-blue-build.md).

## Problem or opportunity

A parseable component list can be structurally invalid or describe another build. Operators need a repeatable way to generate and compare inventories.

## Proposed outcome

Evaluate pinned Syft in offline inventory-only mode on an explicitly supplied bounded local artifact, plus CycloneDX JSON schema and SPDX document validators. Prefer existing Rust parsers and packaged schemas where they satisfy the same checks. Compare additions, removals and changes under stable identities. Separate supported, countable and fully validated versions.

Reuse or review [inputs.md](../../../integrations/project/template/docs/reference/inputs.md) · [bom-1.6.schema.json](../../../src/supply_chain/schemas/bom-1.6.schema.json) · [inventory.rs](../../../src/team/service/reviews/inventory.rs).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a supported local fixture is inventoried, ScorchKit shall produce an attributed SBOM and a reproducible normalized count. | Test offline Syft against a tiny known artifact on each architecture. Compare normalized identities across repeated runs. |
| REQ-002 | When a document is countable but fails its declared validation profile, ScorchKit shall keep the count and validation outcomes distinct. | Try a missing required field, duplicate IDs, an unsupported version and an external reference. |
| REQ-003 | When two approved inventories are compared, ScorchKit shall report additions, removals and changed fields under the proper build IDs. | Reorder components, then change one version, add one entry and remove one entry. Keep ambiguity explicit. |
| REQ-004 | When a generator or validator is unavailable, ScorchKit shall record missing coverage for that capability. | Remove a utility in a test image. Confirm no silent substitute and no automatic download. |

## Scope notes

No image-name lookup, registry or package retrieval, executable input, arbitrary extraction, external schema resolution or client-supplied flags. Reject unsupported shapes and unsafe archive entries. Preserve the original single-file size limit until a distinct bounded artifact contract is reviewed.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B08](../tickets/closed/TICKET-102-blue-provenance.md).
