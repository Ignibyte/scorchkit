---
title: TICKET-095-blue-capabilities
status: done
ticket_number: 095
type: feature
created: 2026-12-21
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-capabilities.md
pipeline_spec: docs/planning/pipeline/completed/blue-capabilities.spec.md
---

# Show which defensive checks are callable in this project

## Summary

Expose a read-only catalog tied to the project and session. List tool identity, accepted formats, required inputs, whether a provider is required, allowed operation, last verified run and exact reason for any gap. Separate packaged, registered, advertised, allowed and successfully exercised states. Record the worker image and policy revision. Treat context changes as a reason to refresh.

## Why

A manager sees a reader in core or a utility in Kali and assumes it can run. Present a capability report for the current project, worker and client before assigning work.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a session starts, ScorchKit shall show exactly the project operations actually advertised. | Compare discovery with and without a bound report against the observed three and two legacy tools. |
| REQ-002 | When an operation lacks its worker, permission or input, ScorchKit shall identify the missing prerequisite. | Independently remove the image, the input and the grant. Confirm none is reported as a clean check. |
| REQ-003 | When a utility is installed but has no registered operation, ScorchKit shall exclude it from the callable list. | Use the recorded sqv and dpkg-query baseline and a Mac-only tool. |
| REQ-004 | When the image or session changes, ScorchKit shall invalidate the old readiness result. | Change the pinned ID or session, then demonstrate that a stale success cannot authorize a new operation. |

## Scope

No arbitrary command or path arguments. No host PATH lookup or remote installation from a tool call.

## Locked decisions

- Scope the catalog to a fresh project session and the pinned ARM64 worker. No tool may select a path, command, image or provider. Only the existing three inventory operations can run. Keep B03 durable execution and B04A managed authorizations separate.

## Recon

- [Host readiness](../../../architecture/host-readiness.md) requires actual discovery and responses. The existing checker exposes two or three operations based on its input binding. The kit can use its verified local stream and B01 history to bind a session without a new service.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-capabilities.spec.md`

## Log

- 2026-12-21: opened.
- 2026-12-22. The real Codex app server listed and executed all three checks in an isolated ARM64 project without a model. See [inspection and validation](../../pipeline/completed/blue-capabilities.notes.md).
