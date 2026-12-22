---
title: TICKET-115-component-architecture
status: done
ticket_number: 115
type: docs
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-component-architecture.md
pipeline_spec: docs/planning/pipeline/completed/component-architecture.spec.md
---

# Describe the project components and their trust boundaries

## Summary

Document the existing defensive project data flow, long-lived services, transient jobs and ownership of state. Provide a small diagram in the root README with a detailed counterpart under docs/architecture/project-runtime.md.

## Why

The project service and full operator CLI display the same executable name. Readers can confuse a transient measurement with a persisted decision or assume a running image grants permission.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader identifies an executable, ScorchKit shall distinguish Core as a library, the full CLI, project launcher, runtime, worker, PostgreSQL and the report builder. | Trace each name to its package, image or local entry point. |
| REQ-002 | When a review starts, ScorchKit shall show the host launcher asking the service for a decision, invoking the isolated worker when approved and returning a result for validation. | Compare the diagram with a fictional inventory receipt. |
| REQ-003 | When a service restarts, ScorchKit shall identify which inputs, storage bindings, authorities and records must be preserved. | Compare project history across a disposable restart. |

## Scope

- Keep the current release labels accurate while recording the intended binary identities. Preserve history and links.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Locked decisions

- Describe 1.3.16 separately from the intended names.
- Trace a single inventory action from approval to citation.

## Recon

Source layout and preflight alone do not show what an installed client actually invokes. Follow a receipt through the launcher and service and check the pinned kit after restart.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/component-architecture.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Verified the component map against all four image identities and the README walkthrough in two shells. Both briefs survived restart. See [inspection and validation](../../pipeline/completed/component-architecture.notes.md).
