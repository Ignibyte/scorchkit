---
title: Bootstrap a Docker project for native OMP review and independent report modules
pipeline_id: 5b8cd212-0ff7-49d1-b4f2-f9b6556731b8
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-089
ticket_doc: docs/planning/tickets/closed/TICKET-089-project-bootstrap.md
aar: docs/planning/knowledge/aar/AAR-089-project-bootstrap.md
created: 2026-12-21
---

# Bootstrap a Docker project for native OMP review and independent report modules — spec

## Intent

Ship the new-user experience from section 8. A separate release creates a local review project and starts Docker. Plain OMP opens that project with its own instructions, reviewers and history. Users can develop offline reporting modules without core source or a host compiler.

## Scope

- Include the release contract, native Linux ARM64 application, per-project storage, template, OMP discovery, independent report SDK, upgrade, migration and acceptance in one end-to-end ticket. The roadmap numbers 089–099 were proposals.
- Keep the existing VM and original records available for rollback. No target operations, scanner automation, credential handling by containers, publication or live provider calls.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a new user initializes a project, the distribution shall work without a core checkout or local Rust installation. | Install the packaged release in a fresh home and run the proposed commands. |
| REQ-002 | When a project starts on this Mac, the Linux ARM64 image shall run the Rust review engine with persistent project storage. | Use real Docker Compose and PostgreSQL. Verify architecture, restart and cross-project separation. |
| REQ-003 | When a user runs plain omp in the project, the manager shall identify the project, its capabilities and prior work using local context. | Use the native interactive binary with a loopback model and inspect generated context and terminal result inside and outside two projects. |
| REQ-004 | When a review is requested, the project shall supply scoped role instructions and separate opinions from saved observations. | Exercise reviewer dispatch and compare the underlying citation before and after. |
| REQ-005 | When an operator builds a local report, the project shall compile its source in Docker against a standalone SDK. | Build and run a changed report using a private fixture. Reject invalid and incompatible inputs. |
| REQ-006 | When managed files change, an upgrade shall preserve user-owned modules, settings and documents. | Compare digests after applying and rolling back an update and refusing conflicts. |
| REQ-007 | When an operator restores a snapshot, the project shall verify retained records independently before accepting them. | Restore into disposable storage and test damage, isolation, VM parity and rollback. |
| REQ-008 | When this Mac switches after acceptance, native omp shall work outside the project and the former launcher shall remain available under omp-inventory. | Check real command locations, project detection and the existing shortcut. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Publish a project kit separately from the Rust distribution. | Users own project source and need no core checkout. |
| 2 | Use ordinary OMP in the selected working directory. | The previous launcher hardcodes its source. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-089-project-bootstrap.md`
- AAR: `docs/planning/knowledge/aar/AAR-089-project-bootstrap.md`
- Architecture guidance in docs/architecture/workspace.md and docs/architecture/extensions.md.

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
