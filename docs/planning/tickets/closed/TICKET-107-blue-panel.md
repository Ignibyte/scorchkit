---
title: TICKET-107-blue-panel
status: done
ticket_number: 107
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-panel.md
pipeline_spec: docs/planning/pipeline/completed/blue-panel.spec.md
---

# Coordinate independent specialists and closing review

## Summary

Package host-neutral role instructions and a project-local host adapter for manager, BUILD, TENANT, SESSION, AUDIT, CONFIG, evidence review and CLOSE. Map each role to its typed read or check, permitted excerpt and return contract. Reuse the formal four-control panel unchanged. Keep CONFIG and report interpretation as separate work with their own status. Reconcile additional requirements before declaring the broader review complete.

## Why

The checkout has role descriptions. The project needs evidence that distinct reviewers received the right questions and actually used their authorized checks.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the manager opens an approved round, ScorchKit shall assign exactly the applicable questions and the minimum authorized tools. | Exercise a BUILD-only review and a full round. Verify tool call receipts, returned assignment IDs, input digests and distinct session identities. |
| REQ-002 | When a specialist is interrupted, refuses, times out or disputes another interpretation, ScorchKit shall preserve the distinct event and unresolved work. | Resume after a partial round. Reject duplicate, stale and wrong-role replies and retain the other accepted responses. |
| REQ-003 | When the formal panel has all required replies, ScorchKit shall issue a separate closing assignment to a distinct reviewer. | Attempt early closure and author reuse. Verify identical opinions do not multiply underlying evidence. |
| REQ-004 | When a supplementary requirement remains open, ScorchKit shall show the remaining gap outside the formal panel. | Complete all four controls with CONFIG pending. Compare offline and manager output and confirm no overall clearance. |
| REQ-005 | When a specialist delegates or returns a result, ScorchKit shall enforce B04A for the whole assignment lineage. | Try a nested reviewer, sibling substitution, stale completion and missing child event. Compare accepted receipts with the independent closing decision. |

## Scope

Distinct sessions, pinned role and input, one recorded opinion per assignment, bounded concurrency and clear cancellation. No automatic provider pivot, invented reviewer, self-approval or tool inheritance. Tests must label simulated responses.

## Locked decisions

- Reuse the unchanged formal panel coordinator on the pinned controls input. Atomically grant one project assignment per applicable control and a separate CLOSE only after all replies.
- Require a distinct declared session and private principal per formal seat. Preserve observed work, opinions and lifecycle gaps separately.
- Keep supplementary CONFIG and EVIDENCE outside formal coverage. Require both the panel return and an independent attestation over the final project snapshot.

## Recon

Read the offline panel and coordinator, role and specialist guide, host adapter, fixture, B04A and B12. The existing assignment manager protects descendants and proof. The offline panel already makes assignment and closing identity stable across sibling replies. Use both with the same original pinned reading and reuse the shipped specialist skills.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-panel.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Compared formal IDs, recorded nested receipts and distinct replies, and blocked standalone closure on a pending configuration comparison. See [inspection and validation](../../pipeline/completed/blue-panel.notes.md).
