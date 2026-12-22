---
title: Describe the project components and their trust boundaries
pipeline_id: c086ad05-8815-48b4-bb6b-8392c968a97e
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-115
ticket_doc: docs/planning/tickets/closed/TICKET-115-component-architecture.md
aar: docs/planning/knowledge/aar/AAR-115-component-architecture.md
created: 2026-12-22
---

# Describe the project components and their trust boundaries — spec

## Intent

The project service and full operator CLI display the same executable name. Readers can confuse a transient measurement with a persisted decision or assume a running image grants permission. Document the existing defensive project data flow, long-lived services, transient jobs and ownership of state. Provide a small diagram in the root README with a detailed counterpart under docs/architecture/project-runtime.md.

## Scope

- Keep the current release labels accurate while recording the intended binary identities. Preserve history and links.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader identifies an executable, ScorchKit shall distinguish Core as a library, the full CLI, project launcher, runtime, worker, PostgreSQL and the report builder. | Trace each name to its package, image or local entry point. |
| REQ-002 | When a review starts, ScorchKit shall show the host launcher asking the service for a decision, invoking the isolated worker when approved and returning a result for validation. | Compare the diagram with a fictional inventory receipt. |
| REQ-003 | When a service restarts, ScorchKit shall identify which inputs, storage bindings, authorities and records must be preserved. | Compare project history across a disposable restart. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Describe 1.3.16 separately from the intended names. | Operators need instructions that match their installed executable. |
| 2 | Trace a single inventory action from approval to citation. | Host Docker access stays outside the service and the worker. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-115-component-architecture.md`
- AAR: `docs/planning/knowledge/aar/AAR-115-component-architecture.md`
- See `docs/architecture/project-runtime.md` and the design section in the companion notes.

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
