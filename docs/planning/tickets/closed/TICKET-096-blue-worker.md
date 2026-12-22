---
title: TICKET-096-blue-worker
status: done
ticket_number: 096
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-worker.md
pipeline_spec: docs/planning/pipeline/completed/blue-worker.spec.md
---

# Record bounded Kali checks in the existing Docker project

## Summary

Deliver one project extension using the pinned headless Kali worker and the existing project engine and records volume. The host selects a bounded input, dispatches a fixed operation and commits a validated aggregate result to the correct project. Keep prior records, reject input changes and retain per-attempt provenance. Add image inventory using a fixed dpkg-query operation on the worker image, labeled separately from application dependencies.

## Why

The inventory worker and the existing Docker project have separate histories. A user should select an input once and see the same citation in their project after a restart.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a selected inventory is measured through the project, ScorchKit shall record one scoped observation with its original citation. | Compare all four input formats across CLI, MCP and history, including retry of the same request and a separate intentional observation. |
| REQ-002 | When a worker inventory is requested, ScorchKit shall label its package counts with the actual worker image ID. | Compare a fixed image result to its installed package records. Confirm application counts stay unchanged. |
| REQ-003 | When a worker is interrupted or returns a malformed result, ScorchKit shall record a failed attempt without committing a measurement. | Exercise missing image, altered output, invalid input, delayed input and resource exhaustion. |
| REQ-004 | When a check starts, ScorchKit shall enforce the documented isolation profile. | Inspect a running fixture, compare Docker configuration and confirm cleanup, bounded audit and no external egress. |

## Scope

Preserve the current offline profile including immutable image ID, nonroot user, no network, no host or daemon mounts, read-only root, capability drop, input, time, process, output and memory bounds. Storage stays in the existing project service.

## Locked decisions

- Revalidate each dispatch and commit through the existing Rust service and records volume.
- Validate the bounded result independently against the selected bytes. Store only aggregates and scoped identifiers.
- Expose a fixed worker package count under its own grant.

## Recon

The existing inventory parser, 093 aggregate profile, 094 measurement origin and 095 shared discovery can be reused. Keep host launch and readback inside one exclusive check. Use a durable start and a separate terminal event so interrupted work is visible. Keep the legacy backup format unchanged.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-worker.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Validated all four formats, independent worker counts and recovery after interruption on Linux ARM64. See [inspection and validation](../../pipeline/completed/blue-worker.notes.md).
