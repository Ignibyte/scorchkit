---
title: Record bounded Kali checks in the existing Docker project
pipeline_id: bf7ddb8f-fb0b-49e7-a926-e31dbcf69a63
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-096
ticket_doc: docs/planning/tickets/closed/TICKET-096-blue-worker.md
aar: docs/planning/knowledge/aar/AAR-096-blue-worker.md
created: 2026-12-22
---

# Record bounded Kali checks in the existing Docker project — spec

## Intent

Deliver one project extension using the pinned headless Kali worker and the existing project engine and records volume. The host selects a bounded input, dispatches a fixed operation and commits a validated aggregate result to the correct project. Keep prior records, reject input changes and retain per-attempt provenance. Add image inventory using a fixed dpkg-query operation on the worker image, labeled separately from application dependencies.

## Scope

Preserve the current offline profile including immutable image ID, nonroot user, no network, no host or daemon mounts, read-only root, capability drop, input, time, process, output and memory bounds. Storage stays in the existing project service.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a selected inventory is measured through the project, ScorchKit shall record one scoped observation with its original citation. | Compare all four input formats across CLI, MCP and history, including retry of the same request and a separate intentional observation. |
| REQ-002 | When a worker inventory is requested, ScorchKit shall label its package counts with the actual worker image ID. | Compare a fixed image result to its installed package records. Confirm application counts stay unchanged. |
| REQ-003 | When a worker is interrupted or returns a malformed result, ScorchKit shall record a failed attempt without committing a measurement. | Exercise missing image, altered output, invalid input, delayed input and resource exhaustion. |
| REQ-004 | When a check starts, ScorchKit shall enforce the documented isolation profile. | Inspect a running fixture, compare Docker configuration and confirm cleanup, bounded audit and no external egress. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Revalidate each dispatch and commit through the existing Rust service and records volume. | Keep acquisition, failure and measurement distinct and allow intentional new observations. |
| 2 | Validate the bounded result independently against the selected bytes. Store only aggregates and scoped identifiers. | Preserve citation compatibility while preventing partial or mismatched measurements. |
| 3 | Expose a fixed worker package count under its own grant. | The installed image package database describes the worker alone. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-096-blue-worker.md`
- AAR: `docs/planning/knowledge/aar/AAR-096-blue-worker.md`
- [Kit architecture](../../../../integrations/project/template/docs/architecture.md) and [worker baseline](../../intake/INTAKE-blue-capabilities.md#verified-inventory).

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
