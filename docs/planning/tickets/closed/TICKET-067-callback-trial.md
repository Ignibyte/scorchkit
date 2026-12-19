---
title: TICKET-067-callback-trial
status: done
ticket_number: 067
type: docs
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/callback-trial.spec.md
---

# Observe trusted host callbacks on a synthetic review

## Summary

Verify actual host delivery of Stop, SubagentStop and Interrupt on registered synthetic reviews.

## Why

The existing automated cases call the public hook manually. They cannot establish that the installed host emits a matching event.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the host ends a turn, the trial shall compare host observations with the passive callback receipt. | Check the actual callback status, terminal flag, session state and two independent reads. |
| REQ-002 | When a child completes, the trial shall distinguish its own observation from parent termination. | Compare the parent registration before the child, after the child and at terminal replay. |
| REQ-003 | When an operator interrupts a disposable turn, the trial shall report whether the callback recorded interruption and retained the original gaps. | Check the stopped state against the saved fixture and distinguish any missing callback. |

## Scope

- Include a local compatibility trial with a synthetic panel, host-issued events, restart checks and a guide to interpreting discrepancies.
- Exclude changing hook trust, global configuration, private inputs, provider routing or target actions.

## Locked decisions

- Register only fresh synthetic sessions in the trusted project. An event can update a local lifecycle record but cannot submit another task or approve evidence.

## Recon

- Compare the same review before and after a callback.
- Distinguish configured, trusted and observed events.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/callback-trial.spec.md`

## Log

- 2026-12-19: opened.
