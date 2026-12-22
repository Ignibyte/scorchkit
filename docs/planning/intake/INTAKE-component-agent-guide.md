---
title: INTAKE-component-agent-guide
status: promoted
created: 2026-12-22
ticket: TICKET-118
pipeline_spec: docs/planning/pipeline/completed/component-agent-guide.spec.md
---

# Align project and agent instructions with observed component responsibilities

**A04** · Project component identity and operating guidance

## Problem or opportunity

Instructions in installed projects need to describe the difference between a local tool, an approved action and a completed measurement.

## Proposed outcome

Update managed project guidance, role instructions, review skills and operator documentation consistently. Keep private authority on the operator side.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an agent opens an installed project, ScorchKit shall direct it to the current brief and authorized operations, explain the launcher and service responsibilities and prohibit inference from tool installation. | Inspect generated guidance for each supported host and compare it with live doctor fields. |
| REQ-002 | When a role receives an assignment, ScorchKit shall point to the existing evidence, reply, refusal and stopping rules for that scope. | Check role guidance against fictional assigned and denied operations. |
| REQ-003 | When a project is upgraded, ScorchKit shall deliver the new managed guidance without overwriting operator-owned preferences or custom reports. | Compare managed file digests and operator files in a disposable upgrade. |

## Scope notes

No automatic installation of host registrations, hooks, models or credentials.
