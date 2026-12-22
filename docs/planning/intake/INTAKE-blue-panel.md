---
title: INTAKE-blue-panel
status: promoted
created: 2026-12-21
ticket: TICKET-107
pipeline_spec: docs/planning/pipeline/completed/blue-panel.spec.md
---

# Coordinate independent specialists and closing review

**B13** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Manager and specialist host maintainer

Depends on [B04A](../tickets/closed/TICKET-098-blue-enforcement.md), [B05](../tickets/closed/TICKET-099-blue-manager.md), [B08](../tickets/closed/TICKET-102-blue-provenance.md), [B09](../tickets/closed/TICKET-103-blue-reports.md), [B10](../tickets/closed/TICKET-104-blue-configuration.md), [B11](../tickets/closed/TICKET-105-blue-certificates.md), [B12](../tickets/closed/TICKET-106-blue-controls.md).

## Problem or opportunity

The checkout has role descriptions. The project needs evidence that distinct reviewers received the right questions and actually used their authorized checks.

## Proposed outcome

Package host-neutral role instructions and a project-local host adapter for manager, BUILD, TENANT, SESSION, AUDIT, CONFIG, evidence review and CLOSE. Map each role to its typed read or check, permitted excerpt and return contract. Reuse the formal four-control panel unchanged. Keep CONFIG and report interpretation as separate work with their own status. Reconcile additional requirements before declaring the broader review complete.

Reuse or review [panel.rs](../../../src/controls/panel.rs) · [coordinator.rs](../../../src/controls/coordinator.rs) · [SKILL.md](../../../.agents/skills/scorchkit-manage-review/SKILL.md) · [specialist-review.md](../../../docs/guide/specialist-review.md) · [panel.json](../../../tests/fixtures/controls/panel.json).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the manager opens an approved round, ScorchKit shall assign exactly the applicable questions and the minimum authorized tools. | Exercise a BUILD-only review and a full round. Verify tool call receipts, returned assignment IDs, input digests and distinct session identities. |
| REQ-002 | When a specialist is interrupted, refuses, times out or disputes another interpretation, ScorchKit shall preserve the distinct event and unresolved work. | Resume after a partial round. Reject duplicate, stale and wrong-role replies and retain the other accepted responses. |
| REQ-003 | When the formal panel has all required replies, ScorchKit shall issue a separate closing assignment to a distinct reviewer. | Attempt early closure and author reuse. Verify identical opinions do not multiply underlying evidence. |
| REQ-004 | When a supplementary requirement remains open, ScorchKit shall show the remaining gap outside the formal panel. | Complete all four controls with CONFIG pending. Compare offline and manager output and confirm no overall clearance. |
| REQ-005 | When a specialist delegates or returns a result, ScorchKit shall enforce B04A for the whole assignment lineage. | Try a nested reviewer, sibling substitution, stale completion and missing child event. Compare accepted receipts with the independent closing decision. |

## Scope notes

Distinct sessions, pinned role and input, one recorded opinion per assignment, bounded concurrency and clear cancellation. No automatic provider pivot, invented reviewer, self-approval or tool inheritance. Tests must label simulated responses.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B14](../tickets/closed/TICKET-108-blue-recheck.md).
