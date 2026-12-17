---
title: TICKET-049-specialist-review
status: done
ticket_number: 049
type: feature
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/specialist-review.spec.md
---

# Coordinate specialist reviews of saved control evidence

## Summary

Make the host-managed specialist round repeatable through review-controls, six role skills and a replayable closing review.

## Why

The PHP rehearsal used private one-off assignments. A stale or misrouted answer could be mistaken for a current specialist review.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a manager supplies a panel, ScorchKit shall assign each applicable control to its dedicated skill on the pinned evidence. | Reverse brief order and compare the assignment IDs, skills and evidence. |
| REQ-002 | When the host returns opinions, ScorchKit shall reject stale or duplicate assignments and reused reviewer identities. | Replay changed inputs, unknown references, duplicate replies and reused authors through the CLI. |
| REQ-003 | When the final specialist replies, ScorchKit shall offer a closing assignment bound to the normalized responses. | Try premature closure and replay closure against a changed opinion. |
| REQ-004 | When a panel is active, ScorchKit shall keep open work visible on stop and preserve formal control outcomes. | Compare JSON, HTML and stopped reviews with the original signed and unsigned cases. |
| REQ-005 | When a host follows the manager skill, each reviewer shall return a role-specific advisory response on saved records only. | Exercise the skills with isolated evidence and verify a bounded round and replay. |

## Scope

- In scope are explicit, digest-bound assignments, advisory replies, an independent closing role, private reports, operator guidance and offline acceptance tests.
- Outside this ticket are engine model dispatch, new permissions, automatic hook retries, live testing, publication and edits to product repositories.

## Locked decisions

- Keep the existing model-neutral control and stop contracts.

## Recon

- Reuse the opinion ledger in 044 and the coordinator and terminal snapshot in 048.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/specialist-review.spec.md`

## Log

- 2026-12-17: opened.
