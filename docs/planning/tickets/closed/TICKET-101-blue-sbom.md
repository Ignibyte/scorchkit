---
title: TICKET-101-blue-sbom
status: done
ticket_number: 101
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-sbom.md
pipeline_spec: docs/planning/pipeline/completed/blue-sbom.spec.md
---

# Generate and validate offline software inventories

## Summary

Evaluate pinned Syft in offline inventory-only mode on an explicitly supplied bounded local artifact, plus CycloneDX JSON schema and SPDX document validators. Prefer existing Rust parsers and packaged schemas where they satisfy the same checks. Compare additions, removals and changes under stable identities. Separate supported, countable and fully validated versions.

## Why

A parseable component list can be structurally invalid or describe another build. Operators need a repeatable way to generate and compare inventories.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a supported local fixture is inventoried, ScorchKit shall produce an attributed SBOM and a reproducible normalized count. | Test offline Syft against a tiny known artifact on each architecture. Compare normalized identities across repeated runs. |
| REQ-002 | When a document is countable but fails its declared validation profile, ScorchKit shall keep the count and validation outcomes distinct. | Try a missing required field, duplicate IDs, an unsupported version and an external reference. |
| REQ-003 | When two approved inventories are compared, ScorchKit shall report additions, removals and changed fields under the proper build IDs. | Reorder components, then change one version, add one entry and remove one entry. Keep ambiguity explicit. |
| REQ-004 | When a generator or validator is unavailable, ScorchKit shall record missing coverage for that capability. | Remove a utility in a test image. Confirm no silent substitute and no automatic download. |

## Scope

No image-name lookup, registry or package retrieval, executable input, arbitrary extraction, external schema resolution or client-supplied flags. Reject unsupported shapes and unsafe archive entries. Preserve the original single-file size limit until a distinct bounded artifact contract is reviewed.

## Locked decisions

- Keep generation, document validation, normalized comparison and signed release binding separate.
- Share the local CycloneDX 1.6 schema and count readers. Support a named, restrictive SPDX 2.3 package subset.
- Treat pinned Syft 1.50.0 as unavailable. Select native generation explicitly and keep external-platform claims open.

## Recon

Read the existing inventory formats, B06 examination and manager decisions, embedded schema retriever, architecture and tool matrix. The pre-existing measurement rejects duplicate fields. Use that reader, the exact embedded schema and current assignment instead of an additional project service.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-sbom.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Rehearsed private generation and retry recovery, invalid references, comparison by stable identity and missing utilities on ARM64. See [inspection and validation](../../pipeline/completed/blue-sbom.notes.md).
