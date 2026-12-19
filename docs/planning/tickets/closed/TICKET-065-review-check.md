---
title: TICKET-065-review-check
status: done
ticket_number: 065
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/review-check.spec.md
---

# Preserve unresolved reviews at host shutdown and document defensive replay

## Summary

Give analysts one local check for saved evidence, skill inventory and host shutdown. Preserve an explicit denial and partial progress across callbacks and replay.

## Why

A completed host turn can be mistaken for a verified review. Existing separate tests leave the combined denial and callback behavior unclear.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a host ends a partial synthetic review, the report shall retain the outstanding reason, completed opinions, original counts and unchanged formal coverage. | Exercise the CLI with a child stop, parent stop or interruption and repeated replay. |
| REQ-002 | When an operator checks local review support on Unix, a single recipe shall exercise the skill inventory, saved findings and lifecycle checks without invoking a provider. | Run the recipe and verify the named cases in its output. |
| REQ-003 | When an analyst follows the README, the linked plan shall distinguish local results from live access and product verification. | Check the links and compare the results with the public CLI. |

## Scope

- Include local CLI integration tests, a review check recipe, README and defensive end-to-end test plan.
- Exclude live providers, external dispatch, target registration, scans, credential handling and hook installation.

## Locked decisions

- Keep the current review schema and passive callback contract.

## Recon

- Tickets 048, 057 and 059 cover the saved reader, skills and foundation rehearsal separately.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-check.spec.md`

## Log

- 2026-12-19: opened.
