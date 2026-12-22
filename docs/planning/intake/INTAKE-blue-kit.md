---
title: INTAKE-blue-kit
status: promoted
created: 2026-12-21
ticket: TICKET-110
pipeline_spec: docs/planning/pipeline/completed/blue-kit.spec.md
---

# Package a single project with safe upgrades and recovery

**B16** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Distribution maintainer

Depends on [B03](../tickets/closed/TICKET-096-blue-worker.md), [B04A](../tickets/closed/TICKET-098-blue-enforcement.md), [B05](../tickets/closed/TICKET-099-blue-manager.md), [B13](../tickets/closed/TICKET-107-blue-panel.md), [B15](../tickets/closed/TICKET-109-blue-status.md).

## Problem or opportunity

The signed project release and separate local defense prototype need a single supported setup without requiring a core checkout or a second identity.

## Proposed outcome

Deliver a pinned candidate of the existing project kit with the Kali worker, engine, private database, report compiler, project roles, scoped MCP and documentation. Keep the one-command launcher and allow host choice, including a local CLI session with no model. Preserve the existing OMP installation and user-owned configuration. Keep credentials on the host. Test preflight, backup, import, upgrade and rollback before any distribution.

Reuse or review [README.md](../../../integrations/project/distribution/README.md) · [compose.yaml](../../../integrations/project/template/compose.yaml) · [README.md](../../../integrations/project/README.md) · [acceptance.py](../../../integrations/project/tests/acceptance.py) · [install.py](../../../integrations/defense/install.py).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a clean operator bootstraps the candidate, ScorchKit shall provide one project with verified worker and local review access without a core checkout. | Use a disposable clean account without Rust, OMP or model credentials for the Blue path. Verify setup, restart and offline review. |
| REQ-002 | When the operator changes host in a prepared project, ScorchKit shall retain the same project, history and approved facts. | Open the same synthetic project through the available supported clients. Compare immutable identities and confirm host permissions remain independent. |
| REQ-003 | When an existing project upgrades and rolls back, ScorchKit shall preserve prior observations, citations, custom reports and user files. | Compare pre-upgrade and restored histories and test an interrupted migration, full storage, a missing volume and a conflicting managed file. |
| REQ-004 | When a required image or approved platform is missing, ScorchKit shall stop before changing the active project. | Test unsigned, wrong-architecture, stale and missing images. Show the last recoverable state. |
| REQ-005 | When a candidate project is installed or upgraded, ScorchKit shall expose the tested enforcement status of each supported host. | Verify Codex, Claude Code and OMP separately in clean profiles. Disable hooks and confirm protected operations still require a valid assignment. |

## Scope notes

New immutable release candidate only. No edits to signed 1.2 assets, global aliases, real volumes, host trust or existing projects. No publication as a side effect of validation.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B17](../tickets/closed/TICKET-111-blue-acceptance.md).
