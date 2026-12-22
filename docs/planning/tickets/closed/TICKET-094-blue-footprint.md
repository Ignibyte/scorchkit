---
title: TICKET-094-blue-footprint
status: done
ticket_number: 094
type: feature
created: 2026-12-21
closed: 2026-12-21
intake: docs/planning/intake/INTAKE-blue-team-review.md
pipeline_spec: docs/planning/pipeline/completed/blue-footprint.spec.md
---

# Bind each review to a project, release and deployment

## Summary

Start with a project the operator already owns. Preserve what connects its components, source, build and deployment, including links the operator cannot yet prove. Reopen that picture after a restart and show exactly which inputs changed.

## Why

This is the first item in the [Blue Team roadmap](../../intake/INTAKE-blue-team-review.md). An inventory citation can recur across builds and deployments. Without explicit relationships a manager can answer today's question with last week's evidence.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator supplies a project declaration, ScorchKit shall show its components, source revision, build identity, deployment, environment and policy version under the existing project ID. | Apply a fictional two-component declaration and compare terminal and JSON output with the expected relationships. |
| REQ-002 | When a connection is only asserted or absent, ScorchKit shall mark its evidence state explicitly. | Omit the build record and compare unknown, declared and corroborated links without inferring provenance from matching names. |
| REQ-003 | When a deployment changes, ScorchKit shall retain the previous snapshot under its original identity. | Reopen two snapshots with the same build and different deployment IDs after a service restart. |
| REQ-004 | When an update has a stale parent, ScorchKit shall reject it without replacing newer work. | Race two clients against one revision, retry the accepted request and check exactly one successor. |
| REQ-005 | When a declaration is invalid or outside its project, ScorchKit shall reject it before persisting any partial state. | Exercise duplicate keys, ambiguous IDs, unsafe input, over-limit data, dangling edges, a wrong volume and a second project with an identical artifact digest. |
| REQ-006 | When an existing 1.2 project has no declaration, ScorchKit shall retain its inventory history with footprint status unknown. | Compare history and citations before and after opt-in upgrade, backup, restore and rollback on a disposable copy. |
| REQ-007 | When the operator previews a declaration, ScorchKit shall describe the proposed change without modifying the accepted snapshot. | Compare state digests before and after preview, then require the exact approved input and parent on apply. |
| REQ-008 | When a footprint operation is denied or accepted, ScorchKit shall emit an audit event free of private paths and raw document values. | Test success, denial, interruption, expiry and redaction canaries through the public client. |

## Scope

- Include a bounded, versioned local declaration, typed relationships, evidence references, history, change preview and a private readback in the existing project kit.
- Exclude automatic discovery, remote access, assessment launches, model dispatch, new tools, publication and changes to the operator's installed projects. The footprint describes ownership and provenance. It cannot authorize an action.

## Locked decisions

- The owner wants one project per application and a shared Kali environment. Preserve project identity when a different host or reviewer opens the application.
- Plan confirmed under the operator’s unattended decision delegation. Design confirmed under the same delegation in the pipeline notes.

## Recon

- The current kit stores inventory observations with optional commit labels. Its citation excludes the release labels. See the [input contract](../../../../integrations/project/template/docs/reference/inputs.md).
- Reuse the kit's existing identity, isolated storage and private Unix socket. Keep the core types independent of the database, host and client. See the [prior acceptance record](../../pipeline/completed/project-bootstrap.notes.md).

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-footprint.spec.md`

## Log

- 2026-12-21: opened.
- 2026-12-22 UTC. Resumed the existing plan with all eight requirements and the original scope.
- 2026-12-22 UTC. Verified on disposable ARM64 projects with the actual 1.2 CLI. See [inspection and validation](../../pipeline/completed/blue-footprint.notes.md).
