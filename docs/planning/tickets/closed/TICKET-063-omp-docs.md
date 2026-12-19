---
title: TICKET-063-omp-docs
status: done
ticket_number: 063
type: docs
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/omp-docs.spec.md
---

# Make OMP the documented host for offline review

## Summary

Direct operators to the OMP synthetic panel, credit the build and explain the maintainer’s decision to retire the previous harness.

## Why

The maintainer is publishing the OMP migration and needs an accurate operating guide.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When opening current review instructions, readers shall find the OMP entry point, its offline scope and a working verification command. | Follow the links and run doctor. |
| REQ-002 | When reading the host decision, readers shall see development credit and the maintainer’s reported experience with repeated blocks even with Daybreak Blue. | Read the README and review host guide. |
| REQ-003 | When consulting earlier work, readers shall be able to distinguish recorded host behavior from current operating instructions. | Review references, evidence links and changelog. |

## Scope

- In scope are current guides, tutorials, host descriptions, planning context and release notes.
- No runtime changes, altered experimental results, new target access or live model setup.

## Locked decisions

- Preserve historical evidence and name the qualified Mac fixture workflow.

## Recon

- Checked the 062 rehearsal, current guides and earlier host references.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/omp-docs.spec.md`

## Log

- 2026-12-19: opened.
