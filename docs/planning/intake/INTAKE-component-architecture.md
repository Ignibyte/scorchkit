---
title: INTAKE-component-architecture
status: promoted
created: 2026-12-22
ticket: TICKET-115
pipeline_spec: docs/planning/pipeline/completed/component-architecture.spec.md
---

# Describe the project components and their trust boundaries

**A01** · Project component identity and operating guidance

## Problem or opportunity

The project service and full operator CLI display the same executable name. Readers can confuse a transient measurement with a persisted decision or assume a running image grants permission.

## Proposed outcome

Document the existing defensive project data flow, long-lived services, transient jobs and ownership of state. Provide a small diagram in the root README with a detailed counterpart under docs/architecture/project-runtime.md.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader identifies an executable, ScorchKit shall distinguish Core as a library, the full CLI, project launcher, runtime, worker, PostgreSQL and the report builder. | Trace each name to its package, image or local entry point. |
| REQ-002 | When a review starts, ScorchKit shall show the host launcher asking the service for a decision, invoking the isolated worker when approved and returning a result for validation. | Compare the diagram with a fictional inventory receipt. |
| REQ-003 | When a service restarts, ScorchKit shall identify which inputs, storage bindings, authorities and records must be preserved. | Compare project history across a disposable restart. |

## Scope notes

Keep the current release labels accurate while recording the intended binary identities. Preserve history and links.
