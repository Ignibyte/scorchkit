---
title: TICKET-110-blue-kit
status: done
ticket_number: 110
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-kit.md
pipeline_spec: docs/planning/pipeline/completed/blue-kit.spec.md
---

# Package a single project with safe upgrades and recovery

## Summary

Deliver a pinned candidate of the existing project kit with the Kali worker, engine, private database, report compiler, project roles, scoped MCP and documentation. Keep the one-command launcher and allow host choice, including a local CLI session with no model. Preserve the existing OMP installation and user-owned configuration. Keep credentials on the host. Test preflight, backup, import, upgrade and rollback before any distribution.

## Why

The signed project release and separate local defense prototype need a single supported setup without requiring a core checkout or a second identity.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a clean operator bootstraps the candidate, ScorchKit shall provide one project with verified worker and local review access without a core checkout. | Use a disposable clean account without Rust, OMP or model credentials for the Blue path. Verify setup, restart and offline review. |
| REQ-002 | When the operator changes host in a prepared project, ScorchKit shall retain the same project, history and approved facts. | Open the same synthetic project through the available supported clients. Compare immutable identities and confirm host permissions remain independent. |
| REQ-003 | When an existing project upgrades and rolls back, ScorchKit shall preserve prior observations, citations, custom reports and user files. | Compare pre-upgrade and restored histories and test an interrupted migration, full storage, a missing volume and a conflicting managed file. |
| REQ-004 | When a required image or approved platform is missing, ScorchKit shall stop before changing the active project. | Test unsigned, wrong-architecture, stale and missing images. Show the last recoverable state. |
| REQ-005 | When a candidate project is installed or upgraded, ScorchKit shall expose the tested enforcement status of each supported host. | Verify Codex, Claude Code and OMP separately in clean profiles. Disable hooks and confirm protected operations still require a valid assignment. |

## Scope

New immutable release candidate only. No edits to signed 1.2 assets, global aliases, real volumes, host trust or existing projects. No publication as a side effect of validation.

## Locked decisions

- Package the existing pinned ARM64 Kali image beside the runtime, compiler and database. Verify all image identities and native architecture before modifying an active installation or project.
- Seal the candidate locally with disposable build-only signature material, verified from a separately checked archive. Expose CLI-first creation, optional host choice and measured enforcement status.
- Retain inventory backup and fresh-project import, additive database migration and original-volume rollback. Check storage and write a bounded transition record before changes to managed files.

## Recon

Read the offline installer, signed channel selection, upgrade handler, original layout test, compose isolation, B03 worker proof, B05 host evidence and the 1.2 compatibility rehearsal. Existing rollback depends on exact managed paths and a retained private volume. Keep the signed online release unchanged and the local candidate separately identified. Reuse the installed worker by content ID.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-kit.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Installed the local ARM64 bundle in an isolated profile and exercised compatible upgrade, rollback, interrupted recovery and a separate inventory import. See [inspection and validation](../../pipeline/completed/blue-kit.notes.md).
