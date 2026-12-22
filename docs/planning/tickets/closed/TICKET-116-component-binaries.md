---
title: TICKET-116-component-binaries
status: done
ticket_number: 116
type: refactor
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-component-binaries.md
pipeline_spec: docs/planning/pipeline/completed/component-binaries.spec.md
---

# Give the runtime and measurement worker distinct executable names

## Summary

Name the primary packaged binaries scorchkit-runtime and scorchkit-worker. Preserve the public scorchkit, scorchkit-project and scorchkit-defense host commands and compatibility with previous entry points.

## Why

The kit runtime shares the full CLI name. The standalone host command and its measurement binary also use the same name.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the kit is built, ScorchKit shall provide distinct runtime and worker binaries and use their canonical names in container commands, service readiness and launcher requests. | Inspect the built images and exercise the real entry points. Verify compatibility names resolve to identical code. |
| REQ-002 | When the launcher selects a worker, ScorchKit shall require its exact pinned image and preserve the existing limits and input contract. | Compare a known fixture, mismatched image rejection and no-network operation before and after the change. |
| REQ-003 | When an earlier project exists, ScorchKit shall preserve the version-specific launcher, integrity checks, storage identity and rollback path. | Install with a previous kit present, transition a disposable project and return to the previous release. |

## Scope

- Use fresh versioned artifacts and update packaging references. No new program execution capabilities, extra privilege, new storage service or provider use.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Locked decisions

- Keep the crate package names and host CLIs stable.
- Use relative links and one binary per final image.
- Rebuild the native worker, record its immutable identity and cut a new local candidate.

## Recon

A host command can share an image executable name without running the same code. Qualify both canonical binaries and retain prior commands as image-local links.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/component-binaries.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Verified UID 65534 entry points, identical fictional results, unchanged isolation, previous-version rollback and historical evidence after restart. See [inspection and validation](../../pipeline/completed/component-binaries.notes.md).
