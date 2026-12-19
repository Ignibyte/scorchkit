---
title: TICKET-068-private-baseline
status: done
ticket_number: 068
type: docs
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/private-baseline.spec.md
---

# Pin a private saved review to its own product and revision

## Summary

Confirm which retained project, policy and revision a private review represents. Keep all application records outside this checkout.

## Why

The project name has more than one implementation. Results from another implementation cannot establish coverage.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator establishes a baseline, the private record shall distinguish the implementation and bind the original identity, revision, scope and policy. | Compare the retained record, verified input inventory and CLI result. |
| REQ-002 | When a different revision or policy is supplied, the rehearsal shall leave the accepted inputs unchanged. | Replay the original under its retained plan before and after a negative check on a separate copy. |
| REQ-003 | When the guide illustrates this workflow, it shall use only synthetic examples. | Resolve the local links and reproduce the documented checks with the public fixtures. |

## Scope

- Include a private review scope record, checks of retained evidence identity and a public operator guide illustrated with the bundled examples.
- Exclude product data or current identifiers in Git, live provider calls, changes to source or project databases, new approvals and any assessment activity.

## Locked decisions

- Bind one retained context to the original projection and review IDs. A digest checks consistency. Trust in its issuer requires a separate check.

## Recon

- Retain sensitive context outside the project and keep the original input bytes private.
- Preserve the original source format and pins when replaying historical records.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/private-baseline.spec.md`

## Log

- 2026-12-19: opened.
