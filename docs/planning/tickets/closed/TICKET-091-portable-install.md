---
title: TICKET-091-portable-install
status: done
ticket_number: 091
type: feature
created: 2026-12-21
closed: 2026-12-21
intake:
pipeline_spec: docs/planning/pipeline/completed/portable-install.spec.md
---

# Distribute one prebuilt project kit for ARM64 and AMD64

## Summary

Ship a portable, prebuilt local inventory kit, a per-user installer and independent installation instructions. Verify installation on a clean machine, another provider and a resumed conversation.

## Why

New users need one verified download and a local project command across supported Docker architectures. They should not need a core checkout or a host Rust toolchain.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator installs the release, the installer shall select Linux ARM64 or AMD64 from the local Docker engine and verify the payload before activation. | Check actual image architectures, cold-load paths, integrity errors, wrong architectures and local socket enforcement. |
| REQ-002 | When starting a project without registry access, the kit shall use bundled service, database and compiler images with pinned identities. | Start with no kit images, record a fixture and compile and export a custom report with pulling disabled. |
| REQ-003 | When installing or upgrading, the kit shall preserve existing commands, records and project-owned edits and support rollback. | Exercise a repeated install, conflicting command, tamper, prior project upgrade, rollback and backup comparison. |
| REQ-004 | When handed only the distribution and published prerequisites, a clean user shall be able to run ordinary OMP in a project without core or host Rust. | Exercise the documented workflow on a new Linux system with separate storage and native OMP. |
| REQ-005 | When using another live provider and resuming OMP, the project shall preserve its guidance and allow a fresh provider reply referencing the previous session. | Check fresh synthetic model responses, selected provider, session continuity and unchanged Mac default. |
| REQ-006 | When the maintainer delivers a kit, the archive shall contain explicit public assets, checksums and install, upgrade and recovery instructions. | Verify archive contents, checksum, user guide, acceptance and both gate receipts. Commit the validated project changes locally. |

## Scope

- Include macOS and Linux with a local Unix Docker engine, ARM64 and AMD64 Linux images, project installation, documentation and disposable verification on fictional inventories.
- Exclude core distribution, registration of new provider accounts, credential migration, public release, remote targets and changes to unrelated applications.

## Locked decisions

- Choose prebuilt containers and local module compilation. Keep account selection in OMP.

## Recon

- The 1.1 distribution assumes ARM64, manual PATH setup and a first-use PostgreSQL pull. Its release identity includes the managed layout and image digests.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/portable-install.spec.md`

## Log

- 2026-12-21: opened.
