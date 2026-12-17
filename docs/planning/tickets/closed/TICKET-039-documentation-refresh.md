---
title: TICKET-039-documentation-refresh
status: done
ticket_number: 039
type: docs
created: 2026-12-16
closed: 2026-12-16
intake:
pipeline_spec: docs/planning/pipeline/completed/documentation-refresh.spec.md
---

# Reconcile the roadmap, delivery guidance and host access documentation

## Summary

Give readers one current roadmap and accurate instructions for review, host access and delivery.

## Why

Completed proposals and old acceptance thresholds look like unfinished features or current policy.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader opens the roadmap, it shall distinguish delivered work, candidate ideas and deployment checks. | Trace the status to the queue, closed tickets and intakes. |
| REQ-002 | When a contributor follows live delivery guidance, it shall direct them through the current pipeline and receipt checks. | Compare the guide and index against the constitution and exercise the documented transitions. |
| REQ-003 | When an operator checks host readiness, the guide shall distinguish Blue access, general MCP and managed review permissions. | Compare with official account guidance and current published contracts. |
| REQ-004 | When a reader follows a local link in the refreshed pages, it shall reach the intended file or heading. | Check paths and fragments before and after archive. |

## Scope

- In scope are current documentation, navigation, historical labels and the ticket record.
- Outside scope are runtime changes, scans, access grants, target data, publishing and policy changes.

## Locked decisions

- Keep historical evidence intact. Leave all operator credentials and targets out of the repository.

## Recon

- TICKETS 035–038, the exploration ledger and the constitution establish the shipped scope.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/documentation-refresh.spec.md`

## Log

- 2026-12-16: opened.
