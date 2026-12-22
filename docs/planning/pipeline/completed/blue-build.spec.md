---
title: Explain package metadata gaps and verify build identity
pipeline_id: eaeb1721-ceb6-4d71-a459-1d34c0e093b1
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-100
ticket_doc: docs/planning/tickets/closed/TICKET-100-blue-build.md
aar: docs/planning/knowledge/aar/AAR-100-blue-build.md
created: 2026-12-22
---

# Explain package metadata gaps and verify build identity — spec

## Intent

Compare an operator-supplied workspace manifest or exported Cargo metadata and lockfile against the expected revision. Match exact name, version and source identity, distinguish local, registry and unresolved cases, and retain the original field counts. Require a distinct build record before associating an inventory with a release. Keep local paths out of the brief.

## Scope

Use supplied data only. Do not run package scripts, build code or trust a self-declared checksum. Apply no Cargo-specific exception to npm, CycloneDX or SPDX.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a supplied workspace matches a local checksum exception, ScorchKit shall explain that exception separately from the aggregate count. | Reproduce the 606 entries, 589 checksums and 17 matching local names and versions on the pinned sample or an equivalent synthetic fixture. |
| REQ-002 | When a name is ambiguous or a version, source or revision differs, ScorchKit shall leave that exception unresolved. | Compare colliding names, different versions, a sourced dependency and missing workspace evidence. |
| REQ-003 | When a release lacks authenticated provenance, ScorchKit shall leave the BUILD decision open. | Supply a complete inventory without a build record, then a wrong-build record and a valid independent fixture. |
| REQ-004 | When the manager requests a summary, ScorchKit shall return only the approved aggregates and citations. | Include private-path and label canaries. Check stored events, model brief and terminal output. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Preserve the existing four-format measurement and explain Cargo exceptions only on exact unique source-free name and version matches at the declared source revision. | Keep the original field counts and classify ambiguous, sourced, missing or inconsistent local evidence as unresolved. |
| 2 | Verify an independent signed statement against the pinned issuer and exact accepted release, source, subject, build and inventory bytes. | A count, workspace or self-declared checksum cannot establish build identity. Preserve the existing control signature reader. |
| 3 | Accept bounded selected bytes through the assigned project service and retain only digests, aggregates and reasons. | Use the approved plan for input and authority binding. No package execution, live assessment, model or raw metadata in the manager brief. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-100-blue-build.md`
- AAR: `docs/planning/knowledge/aar/AAR-100-blue-build.md`
- [Review evidence](../../../architecture/review-evidence.md), [manager acceptance](../completed/blue-manager.notes.md) and [existing issuer reader](../../../../src/controls/evidence.rs).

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
