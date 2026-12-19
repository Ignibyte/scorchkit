---
title: TICKET-070-review-status
status: done
ticket_number: 070
type: feature
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/review-status.spec.md
---

# Share approved offline status and compare saved interpretations

## Summary

Produce one read-only, operator-approved status summary of a saved control review. Compare two attributed interpretations and reconcile cumulative usage independently of the saved decision.

## Why

The operator needs the same facts with both readers offline. Two reviews at the same commit can differ in case counts, outstanding obligations and session state.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator previews a missing, empty or nonempty record, the CLI shall distinguish unknown from zero and show only derived counts, labels and states. | Exercise missing input, both fictional examples, held data and the private text boundary through the CLI. |
| REQ-002 | When a sharing decision does not match the supplied version, the CLI shall withhold the whole view. | Change observations, evidence, aliases and current status independently. Check for empty stdout on invalid input. |
| REQ-003 | When two interpretations differ, the summary shall identify each mismatched claim and keep stale opinions with their own snapshot. | Exercise the two reader roles, incorrect agreement, recorded refusal reasons and a late answer. Compare the original report after replay. |
| REQ-004 | When cumulative usage is present, the summary shall distinguish separate periods, repeated samples, decreases and missing charges. | Test separate sources and sessions, duplicate observations, malformed subsets, zero charges, resets and the seven-attempt totals. |

## Scope

- Include the offline CLI, typed projection, two synthetic examples, operator guidance, reader outcomes, cumulative token and charge records.
- Exclude model integration, target activity, tmux effects, user identities, credential handling, embedded prices, execution and authorization decisions.

## Locked decisions

- Recompute the formal report through the existing reader. Bind each interpretation to that review and each sharing decision to the entire view. Case counts, the host lifecycle and proof have different sources. A conversation cannot change an accepted decision.

## Recon

- Use the saved case set and outstanding controls independently, including after Stop.
- Use the accepted plan and complete snapshot to match an interpretation.
- Distinguish a catalog entry, an unrelated reply and an observed answer on a particular record.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-status.spec.md`

## Log

- 2026-12-19: opened.
