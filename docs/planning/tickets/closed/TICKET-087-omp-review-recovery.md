---
title: TICKET-087-omp-review-recovery
status: done
ticket_number: 087
type: feature
created: 2026-12-20
closed: 2026-12-20
intake: docs/planning/intake/INTAKE-omp-review-recovery.md
pipeline_spec: docs/planning/pipeline/completed/omp-review-recovery.spec.md
---

# Run live inventory and build reviews from OMP

## Summary

Prove ordinary OMP review of a real local inventory through a Linux guest and independent review of build metadata. Keep the existing reader for history. Promote the new experience only after observed live proof.

## Why

Neither previous launcher connects the real manager with the cited record.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When OMP opens the review workspace, the host shall identify the current project, revision and manager without a briefing. | Start from two fresh terminals and compare against the selected project. |
| REQ-002 | When the configured provider is unavailable, the host shall report the interruption. | Observe the unavailable state and zero simulated replies in the live session. |
| REQ-003 | When the manager requests a lockfile count, ScorchKit shall return the observation bound to the selected input. | For each file, compare the cited count with an independent count of its package entries. |
| REQ-004 | When a specialist responds, the host shall attribute the interpretation to its session, reported model and source revision. | Compare the two live child records with the report, including a different reviewer model. |
| REQ-005 | When a partial review resumes, the host shall preserve completed work. | Interrupt one reviewer and compare the earlier citation and assignment history after restart. |
| REQ-006 | When an independent reading disagrees, ScorchKit shall retain the original evidence unchanged. | Compare the source digest before and after a disputed reading. |
| REQ-007 | When the operator switches back to the prior installation, saved projects shall remain readable. | Reopen an existing review and compare its revision and evidence digest. |

## Scope

- In scope are passive inventory counts, release provenance, separate reviewer opinions, restart and installation verification.
- Exclude target operations, arbitrary model tools, new scanner access, permission changes to existing profiles, raw data disclosure and replacing the evidence store.

## Locked decisions

- Use the approved four increments, test on real records and preserve the prior installation.

## Recon

- The guest has a managed review command. The Mac has OMP 19.8.4, an offline reader and a separate chat profile. Prior gate results only cover their earlier purposes.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/omp-review-recovery.spec.md`

## Log

- 2026-12-20: opened.
- 2026-12-20: [Live inventory trial](../../../guide/omp-inventory.md#observed-on-20-december-2026) covered DeepSeek, Muse, interruption recovery and an independent Codex reading. The original daily commands remain installed pending separate-account verification.
- 2026-12-20: The operator approved an isolated fresh home under the existing Mac account for the local rollout. Installed the daily commands, rolled back, verified the earlier report and activated again. The additional live check used six Blackfrost requests and one separate Codex reading. An independent macOS user account remains outside this local acceptance.
