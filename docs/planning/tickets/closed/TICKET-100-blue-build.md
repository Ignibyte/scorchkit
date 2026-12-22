---
title: TICKET-100-blue-build
status: done
ticket_number: 100
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-build.md
pipeline_spec: docs/planning/pipeline/completed/blue-build.spec.md
---

# Explain package metadata gaps and verify build identity

## Summary

Compare an operator-supplied workspace manifest or exported Cargo metadata and lockfile against the expected revision. Match exact name, version and source identity, distinguish local, registry and unresolved cases, and retain the original field counts. Require a distinct build record before associating an inventory with a release. Keep local paths out of the brief.

## Why

A missing checksum count mixes local components and registry entries. BUILD should be able to explain the distinction with evidence for the declared build.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a supplied workspace matches a local checksum exception, ScorchKit shall explain that exception separately from the aggregate count. | Reproduce the 606 entries, 589 checksums and 17 matching local names and versions on the pinned sample or an equivalent synthetic fixture. |
| REQ-002 | When a name is ambiguous or a version, source or revision differs, ScorchKit shall leave that exception unresolved. | Compare colliding names, different versions, a sourced dependency and missing workspace evidence. |
| REQ-003 | When a release lacks authenticated provenance, ScorchKit shall leave the BUILD decision open. | Supply a complete inventory without a build record, then a wrong-build record and a valid independent fixture. |
| REQ-004 | When the manager requests a summary, ScorchKit shall return only the approved aggregates and citations. | Include private-path and label canaries. Check stored events, model brief and terminal output. |

## Scope

Use supplied data only. Do not run package scripts, build code or trust a self-declared checksum. Apply no Cargo-specific exception to npm, CycloneDX or SPDX.

## Locked decisions

- Preserve the existing four-format measurement and explain Cargo exceptions only on exact unique source-free name and version matches at the declared source revision.
- Verify an independent signed statement against the pinned issuer and exact accepted release, source, subject, build and inventory bytes.
- Accept bounded selected bytes through the assigned project service and retain only digests, aggregates and reasons.

## Recon

Read the B05 and B04A cases, inventory parser, defense measurement, saved control input matcher and issuer verification, producer policy, BUILD instructions, footprint and review evidence architecture. The existing recorded 606-entry example provides a count target. Reproduce it with fictional names. Reuse the inventory measurement and extract the existing Ed25519 verifier without changing its behavior. The source revision comes from the approved subject in the accepted snapshot.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-build.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Verified a fictional 606-entry lockfile with 589 checksum fields and 17 local matches through scoped CLI and MCP. See [inspection and validation](../../pipeline/completed/blue-build.notes.md).
