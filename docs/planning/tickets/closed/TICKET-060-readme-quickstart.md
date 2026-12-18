---
title: TICKET-060-readme-quickstart
status: done
ticket_number: 060
type: docs
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/readme-quickstart.spec.md
---

# Introduce ScorchKit with a runnable offline review

## Summary

Introduce ScorchKit with a worked example and explain how agents review saved evidence.

## Why

The first example assumes an installed executable and the review handoffs are scattered across several guides.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader tries the README example, the default CLI shall show the initial handoff for four synthetic assignments. | Run the documented command and compare the handoff with the guide. |
| REQ-002 | When a reader follows a round, the README shall identify the owner, inputs and result of each step through closing, restart and retest. | Trace a partial response and compare the closing and repair steps with the recorded rehearsal. |
| REQ-003 | When a reader chooses a role, the README shall distinguish the six panel roles from the other host and plugin skills. | Check skill names and duties against the files and published catalogs. |
| REQ-004 | When a reader needs more detail, the README shall link to the relevant guides without losing the tested registry counts. | Resolve local links and run the public documentation census. |

## Scope

- In scope are README.md, the changelog and ticket records.
- Runtime behavior, skill definitions, policy and host configuration stay unchanged.

## Locked decisions

- Use only public fixtures. Keep commentary separate from formal evidence.

## Recon

- Checked the specialist guide, the six role files, host inventory and the CLI census contract.

## Notes

- Pipeline spec: `docs/planning/pipeline/completed/readme-quickstart.spec.md`

## Log

- 2026-12-17: opened.
- 2026-12-17 — Verified the README examples, Linux rehearsal, local rendering and pre-archive DIFF gate.
