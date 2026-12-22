---
title: TICKET-118-component-agent-guide
status: done
ticket_number: 118
type: docs
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-component-agent-guide.md
pipeline_spec: docs/planning/pipeline/completed/component-agent-guide.spec.md
---

# Align project and agent instructions with observed component responsibilities

## Summary

Update managed project guidance, role instructions, review skills and operator documentation consistently. Keep private authority on the operator side.

## Why

Instructions in installed projects need to describe the difference between a local tool, an approved action and a completed measurement.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an agent opens an installed project, ScorchKit shall direct it to the current brief and authorized operations, explain the launcher and service responsibilities and prohibit inference from tool installation. | Inspect generated guidance for each supported host and compare it with live doctor fields. |
| REQ-002 | When a role receives an assignment, ScorchKit shall point to the existing evidence, reply, refusal and stopping rules for that scope. | Check role guidance against fictional assigned and denied operations. |
| REQ-003 | When a project is upgraded, ScorchKit shall deliver the new managed guidance without overwriting operator-owned preferences or custom reports. | Compare managed file digests and operator files in a disposable upgrade. |

## Scope

- No automatic installation of host registrations, hooks, models or credentials.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Locked decisions

- Update managed guidance in place and preserve the five digest-bound saved-opinion prompts.
- Separate manager and specialist discovery, evidence, refusal and stopping rules.
- Ship the same guide to each supported host and leave custom files untouched.

## Recon

The project architecture still describes the three-image published kit. Managed assignments, unbound saved opinions and builder jobs need distinct instructions. The five shared reviewer skills are pinned in control records.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/component-agent-guide.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Checked managed guidance, all five saved-opinion identities, private preferences and real CLI receipt submission through restart. See [inspection and validation](../../pipeline/completed/component-agent-guide.notes.md).
