---
title: TICKET-117-component-doctor
status: done
ticket_number: 117
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-component-doctor.md
pipeline_spec: docs/planning/pipeline/completed/component-doctor.spec.md
---

# Report observed component identities and readiness in doctor

## Summary

Extend the existing doctor JSON without dropping established fields. Include each component's identity, role, platform, availability and the basis for its state. Keep authorization separate from readiness.

## Why

The launcher can report availability without explaining which service is live, which image is merely present and what remains unknown.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator runs doctor on a healthy project, ScorchKit shall distinguish the host launcher, running runtime, original database, verified worker image and report builder. | Compare output with actual project and image identities on the current local Docker engine. |
| REQ-002 | When a component is missing, stopped or different, ScorchKit shall withhold any unsupported readiness claim and preserve existing failure behavior. | Exercise stopped, wrong-image and unavailable fixtures using the public launcher. |
| REQ-003 | When a client executable is detected, ScorchKit shall keep availability, trusted integration, provider verification and assigned permissions distinct. | Check a clean home and a host-equipped home, with no private state in output. |

## Scope

- Existing JSON readers must continue working. Do not start a measurement or provider session to show status.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Locked decisions

- Add a components object to successful doctor replies while keeping all prior keys.
- Check Compose identity, image, health and original records mount before reporting readiness.
- Report disposable images as verified and distinguish host detection from service authority.

## Recon

A pinned archive and a prior client rehearsal cannot prove a running service or an active grant. Inspect the actual services and retain the established status checks.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/component-doctor.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Confirmed five component identities with and without installed clients. Stopped and mismatched services failed without partial readiness output. No client or job started. See [inspection and validation](../../pipeline/completed/component-doctor.notes.md).
