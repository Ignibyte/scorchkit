---
title: INTAKE-component-binaries
status: promoted
created: 2026-12-22
ticket: TICKET-116
pipeline_spec: docs/planning/pipeline/completed/component-binaries.spec.md
---

# Give the runtime and measurement worker distinct executable names

**A02** · Project component identity and operating guidance

## Problem or opportunity

The kit runtime shares the full CLI name. The standalone host command and its measurement binary also use the same name.

## Proposed outcome

Name the primary packaged binaries scorchkit-runtime and scorchkit-worker. Preserve the public scorchkit, scorchkit-project and scorchkit-defense host commands and compatibility with previous entry points.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the kit is built, ScorchKit shall provide distinct runtime and worker binaries and use their canonical names in container commands, service readiness and launcher requests. | Inspect the built images and exercise the real entry points. Verify compatibility names resolve to identical code. |
| REQ-002 | When the launcher selects a worker, ScorchKit shall require its exact pinned image and preserve the existing limits and input contract. | Compare a known fixture, mismatched image rejection and no-network operation before and after the change. |
| REQ-003 | When an earlier project exists, ScorchKit shall preserve the version-specific launcher, integrity checks, storage identity and rollback path. | Install with a previous kit present, transition a disposable project and return to the previous release. |

## Scope notes

Use fresh versioned artifacts and update packaging references. No new program execution capabilities, extra privilege, new storage service or provider use.
