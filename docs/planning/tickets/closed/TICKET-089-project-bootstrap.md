---
title: TICKET-089-project-bootstrap
status: done
ticket_number: 089
type: feature
created: 2026-12-21
closed: 2026-12-21
intake:
pipeline_spec: docs/planning/pipeline/completed/project-bootstrap.spec.md
---

# Bootstrap a Docker project for native OMP review and independent report modules

## Summary

Ship the new-user experience from section 8. A separate release creates a local review project and starts Docker. Plain OMP opens that project with its own instructions, reviewers and history. Users can develop offline reporting modules without core source or a host compiler.

## Why

The Mac launcher hardcodes the core checkout and disables project discovery.

## EARS Requirements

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

## Scope

- Include the release contract, native Linux ARM64 application, per-project storage, template, OMP discovery, independent report SDK, upgrade, migration and acceptance in one end-to-end ticket. The roadmap numbers 089–099 were proposals.
- Keep the existing VM and original records available for rollback. No target operations, scanner automation, credential handling by containers, publication or live provider calls.

## Locked decisions

- Compile user reporting code in an isolated container. Keep the engine image immutable.

## Recon

- Docker runs Linux ARM64 and cannot see the external volume. Use explicit input streams with bounded data.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/project-bootstrap.spec.md`

## Log

- 2026-12-21: opened.
