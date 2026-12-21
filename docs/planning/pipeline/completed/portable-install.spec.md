---
title: Distribute one prebuilt project kit for ARM64 and AMD64
pipeline_id: 9fd03cae-0928-4361-8a0f-70f01eb856cf
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-091
ticket_doc: docs/planning/tickets/closed/TICKET-091-portable-install.md
aar: docs/planning/knowledge/aar/AAR-091-portable-install.md
created: 2026-12-21
---

# Distribute one prebuilt project kit for ARM64 and AMD64 — spec

## Intent

Ship a portable, prebuilt local inventory kit, a per-user installer and independent installation instructions. Verify installation on a clean machine, another provider and a resumed conversation.

## Scope

- Include macOS and Linux with a local Unix Docker engine, ARM64 and AMD64 Linux images, project installation, documentation and disposable verification on fictional inventories.
- Exclude core distribution, registration of new provider accounts, credential migration, public release, remote targets and changes to unrelated applications.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator installs the release, the installer shall select Linux ARM64 or AMD64 from the local Docker engine and verify the payload before activation. | Check actual image architectures, cold-load paths, integrity errors, wrong architectures and local socket enforcement. |
| REQ-002 | When starting a project without registry access, the kit shall use bundled service, database and compiler images with pinned identities. | Start with no kit images, record a fixture and compile and export a custom report with pulling disabled. |
| REQ-003 | When installing or upgrading, the kit shall preserve existing commands, records and project-owned edits and support rollback. | Exercise a repeated install, conflicting command, tamper, prior project upgrade, rollback and backup comparison. |
| REQ-004 | When handed only the distribution and published prerequisites, a clean user shall be able to run ordinary OMP in a project without core or host Rust. | Exercise the documented workflow on a new Linux system with separate storage and native OMP. |
| REQ-005 | When using another live provider and resuming OMP, the project shall preserve its guidance and allow a fresh provider reply referencing the previous session. | Check fresh synthetic model responses, selected provider, session continuity and unchanged Mac default. |
| REQ-006 | When the maintainer delivers a kit, the archive shall contain explicit public assets, checksums and install, upgrade and recovery instructions. | Verify archive contents, checksum, user guide, acceptance and both gate receipts. Commit the validated project changes locally. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Preinstall the application and ship the compiler separately. | No host Rust installation or source checkout. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-091-portable-install.md`
- AAR: `docs/planning/knowledge/aar/AAR-091-portable-install.md`
- Architecture in integrations/project/template/docs/architecture.md and docs/architecture/workspace.md.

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
