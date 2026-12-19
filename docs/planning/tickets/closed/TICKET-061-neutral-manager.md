---
title: TICKET-061-neutral-manager
status: done
ticket_number: 061
type: refactor
created: 2026-12-18
closed: 2026-12-18
intake:
pipeline_spec: docs/planning/pipeline/completed/neutral-manager.spec.md
---

# Keep manager and specialist subagents independent of Codex and Daybreak

## Summary

Retire Codex and Daybreak from active workflows. Keep the manager, four independent specialists and separate closer usable on a general AI host through saved records.

## Why

Opaque refusals leave operators unable to distinguish missing work from completed review.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a host loads the release, ScorchKit shall verify a vendor-independent workflow and role inventory. | Public readiness and package contracts |
| REQ-002 | When a manager coordinates saved evidence, ScorchKit shall preserve separate specialist assignments and independent closure. | Replay synthetic panel and interrupted round |
| REQ-003 | When a retired Codex configuration is supplied, ScorchKit shall reject it with migration guidance. | CLI config scenarios |
| REQ-004 | When no provider is chosen, ScorchKit shall leave inference disabled. | Fresh config and doctor output |
| REQ-005 | When a reviewer declines, the manager shall report the gap with a safe reason if available and an explicit unknown otherwise. | Walk through partial handoff |
| REQ-006 | When replaying saved history, ScorchKit shall preserve prior evidence without requiring a live connector. | Offline history regression |

## Scope

- In scope are host packaging, provider configuration, manager instructions, active documentation and contract checks.
- Out of scope are new inference services, local user settings, changes to evidence authority and rewriting historical records.

## Locked decisions

- No automatic substitution. Retain historical evidence.

## Recon

-

## Notes

- Active pipeline: `docs/planning/pipeline/completed/neutral-manager.spec.md`

## Log

- 2026-12-18: opened.
