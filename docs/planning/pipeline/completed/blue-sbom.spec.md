---
title: Generate and validate offline software inventories
pipeline_id: 78f9f34e-42ee-45cd-b259-62ee77cbd8fa
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-101
ticket_doc: docs/planning/tickets/closed/TICKET-101-blue-sbom.md
aar: docs/planning/knowledge/aar/AAR-101-blue-sbom.md
created: 2026-12-22
---

# Generate and validate offline software inventories — spec

## Intent

Evaluate pinned Syft in offline inventory-only mode on an explicitly supplied bounded local artifact, plus CycloneDX JSON schema and SPDX document validators. Prefer existing Rust parsers and packaged schemas where they satisfy the same checks. Compare additions, removals and changes under stable identities. Separate supported, countable and fully validated versions.

## Scope

No image-name lookup, registry or package retrieval, executable input, arbitrary extraction, external schema resolution or client-supplied flags. Reject unsupported shapes and unsafe archive entries. Preserve the original single-file size limit until a distinct bounded artifact contract is reviewed.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a supported local fixture is inventoried, ScorchKit shall produce an attributed SBOM and a reproducible normalized count. | Test offline Syft against a tiny known artifact on each architecture. Compare normalized identities across repeated runs. |
| REQ-002 | When a document is countable but fails its declared validation profile, ScorchKit shall keep the count and validation outcomes distinct. | Try a missing required field, duplicate IDs, an unsupported version and an external reference. |
| REQ-003 | When two approved inventories are compared, ScorchKit shall report additions, removals and changed fields under the proper build IDs. | Reorder components, then change one version, add one entry and remove one entry. Keep ambiguity explicit. |
| REQ-004 | When a generator or validator is unavailable, ScorchKit shall record missing coverage for that capability. | Remove a utility in a test image. Confirm no silent substitute and no automatic download. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep generation, document validation, normalized comparison and signed release binding separate. | An attributed inventory generated from one inert Cargo lockfile describes that input. It cannot prove which packages shipped. |
| 2 | Share the local CycloneDX 1.6 schema and count readers. Support a named, restrictive SPDX 2.3 package subset. | The existing embedded SPDX schema contains license IDs only. Do not claim full SPDX validation. |
| 3 | Treat pinned Syft 1.50.0 as unavailable. Select native generation explicitly and keep external-platform claims open. | The packaged Kali inventory lacks Syft. The documented Linux AMD64 pin cannot authorize an ARM64 worker or an automatic fetch. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-101-blue-sbom.md`
- AAR: `docs/planning/knowledge/aar/AAR-101-blue-sbom.md`
- [Application supply chain](../../../architecture/application-supply-chain.md), [BUILD acceptance](../completed/blue-build.notes.md) and [tool evaluation](../../intake/INTAKE-blue-capabilities.md).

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
