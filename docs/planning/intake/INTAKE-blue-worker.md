---
title: INTAKE-blue-worker
status: promoted
created: 2026-12-21
ticket: TICKET-096
pipeline_spec: docs/planning/pipeline/completed/blue-worker.spec.md
---

# Record bounded Kali checks in the existing Docker project

**B03** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Project runtime maintainer

Depends on [B01](../tickets/closed/TICKET-094-blue-footprint.md), [B02](../tickets/closed/TICKET-095-blue-capabilities.md).

## Problem or opportunity

The inventory worker and the existing Docker project have separate histories. A user should select an input once and see the same citation in their project after a restart.

## Proposed outcome

Deliver one project extension using the pinned headless Kali worker and the existing project engine and records volume. The host selects a bounded input, dispatches a fixed operation and commits a validated aggregate result to the correct project. Keep prior records, reject input changes and retain per-attempt provenance. Add image inventory using a fixed dpkg-query operation on the worker image, labeled separately from application dependencies.

Reuse or review [Dockerfile](../../../integrations/defense/Dockerfile) · [defense.py](../../../integrations/defense/defense.py) · [main.rs](../../../integrations/project/runtime/src/main.rs) · [inventory.rs](../../../src/team/service/reviews/inventory.rs).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a selected inventory is measured through the project, ScorchKit shall record one scoped observation with its original citation. | Compare all four input formats across CLI, MCP and history, including retry of the same request and a separate intentional observation. |
| REQ-002 | When a worker inventory is requested, ScorchKit shall label its package counts with the actual worker image ID. | Compare a fixed image result to its installed package records. Confirm application counts stay unchanged. |
| REQ-003 | When a worker is interrupted or returns a malformed result, ScorchKit shall record a failed attempt without committing a measurement. | Exercise missing image, altered output, invalid input, delayed input and resource exhaustion. |
| REQ-004 | When a check starts, ScorchKit shall enforce the documented isolation profile. | Inspect a running fixture, compare Docker configuration and confirm cleanup, bounded audit and no external egress. |

## Scope notes

Preserve the current offline profile including immutable image ID, nonroot user, no network, no host or daemon mounts, read-only root, capability drop, input, time, process, output and memory bounds. Storage stays in the existing project service.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B04](../tickets/closed/TICKET-097-blue-ledger.md).
