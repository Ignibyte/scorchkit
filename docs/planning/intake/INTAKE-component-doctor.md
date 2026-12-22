---
title: INTAKE-component-doctor
status: promoted
created: 2026-12-22
ticket: TICKET-117
pipeline_spec: docs/planning/pipeline/completed/component-doctor.spec.md
---

# Report observed component identities and readiness in doctor

**A03** · Project component identity and operating guidance

## Problem or opportunity

The launcher can report availability without explaining which service is live, which image is merely present and what remains unknown.

## Proposed outcome

Extend the existing doctor JSON without dropping established fields. Include each component's identity, role, platform, availability and the basis for its state. Keep authorization separate from readiness.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator runs doctor on a healthy project, ScorchKit shall distinguish the host launcher, running runtime, original database, verified worker image and report builder. | Compare output with actual project and image identities on the current local Docker engine. |
| REQ-002 | When a component is missing, stopped or different, ScorchKit shall withhold any unsupported readiness claim and preserve existing failure behavior. | Exercise stopped, wrong-image and unavailable fixtures using the public launcher. |
| REQ-003 | When a client executable is detected, ScorchKit shall keep availability, trusted integration, provider verification and assigned permissions distinct. | Check a clean home and a host-equipped home, with no private state in output. |

## Scope notes

Existing JSON readers must continue working. Do not start a measurement or provider session to show status.
