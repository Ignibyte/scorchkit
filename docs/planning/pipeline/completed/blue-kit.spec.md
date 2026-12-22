---
title: Package a single project with safe upgrades and recovery
pipeline_id: 8da1098c-1420-4cae-8f79-e8bf352ad903
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-110
ticket_doc: docs/planning/tickets/closed/TICKET-110-blue-kit.md
aar: docs/planning/knowledge/aar/AAR-110-blue-kit.md
created: 2026-12-22
---

# Package a single project with safe upgrades and recovery — spec

## Intent

Deliver a pinned candidate of the existing project kit with the Kali worker, engine, private database, report compiler, project roles, scoped MCP and documentation. Keep the one-command launcher and allow host choice, including a local CLI session with no model. Preserve the existing OMP installation and user-owned configuration. Keep credentials on the host. Test preflight, backup, import, upgrade and rollback before any distribution.

## Scope

New immutable release candidate only. No edits to signed 1.2 assets, global aliases, real volumes, host trust or existing projects. No publication as a side effect of validation.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a clean operator bootstraps the candidate, ScorchKit shall provide one project with verified worker and local review access without a core checkout. | Use a disposable clean account without Rust, OMP or model credentials for the Blue path. Verify setup, restart and offline review. |
| REQ-002 | When the operator changes host in a prepared project, ScorchKit shall retain the same project, history and approved facts. | Open the same synthetic project through the available supported clients. Compare immutable identities and confirm host permissions remain independent. |
| REQ-003 | When an existing project upgrades and rolls back, ScorchKit shall preserve prior observations, citations, custom reports and user files. | Compare pre-upgrade and restored histories and test an interrupted migration, full storage, a missing volume and a conflicting managed file. |
| REQ-004 | When a required image or approved platform is missing, ScorchKit shall stop before changing the active project. | Test unsigned, wrong-architecture, stale and missing images. Show the last recoverable state. |
| REQ-005 | When a candidate project is installed or upgraded, ScorchKit shall expose the tested enforcement status of each supported host. | Verify Codex, Claude Code and OMP separately in clean profiles. Disable hooks and confirm protected operations still require a valid assignment. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Package the existing pinned ARM64 Kali image beside the runtime, compiler and database. Verify all image identities and native architecture before modifying an active installation or project. | There is one exercised worker image and one corresponding package inventory. Keep the unqualified AMD64 path held. No online pull or emulated platform claim. |
| 2 | Seal the candidate locally with disposable build-only signature material, verified from a separately checked archive. Expose CLI-first creation, optional host choice and measured enforcement status. | An integrity check in a local build does not attest to a publisher. Avoid reading publisher keys, changing signed 1.2 files, global aliases, provider accounts or real projects. |
| 3 | Retain inventory backup and fresh-project import, additive database migration and original-volume rollback. Check storage and write a bounded transition record before changes to managed files. | A crash can interrupt sequential file replacement. A retry must accept only known preimages and intended replacements. Do not import private authorities or replace a missing original database from an inventory export. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-110-blue-kit.md`
- AAR: `docs/planning/knowledge/aar/AAR-110-blue-kit.md`
- [Distribution procedure](../../../../integrations/project/distribution/README.md), [host readiness](../../../architecture/host-readiness.md), [worker](../completed/blue-worker.notes.md) and [channel](../completed/private-distribution.notes.md).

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
