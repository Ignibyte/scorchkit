---
title: TICKET-052-replay-coverage
status: done
ticket_number: 052
type: feature
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/replay-coverage.spec.md
---

# Explain saved review replay and remaining case coverage

## Summary

Give operators separate replay, source inventory and case follow-up counts on saved reviews.

## Why

Agreement with a saved decision can coexist with unanswered questions.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an export passes validation, the reader shall reconcile declared, received and admitted source records against distinct evidence digests. | Compare a complete fixture, shared digest and empty input. |
| REQ-002 | When the reader replays decisions, the report shall distinguish per-case current check evidence and remaining work from independent proof. | Exercise the supplied pass, failed and superseded checks and a pending context request through the CLI. |
| REQ-003 | When a prior head is supplied, the reader shall preserve deterministic reports for a match and reject any mismatch. | Reopen the existing fixture by its pinned digest and reject a missing item. |

## Scope

- In scope are existing JSON and terminal projections, documentation and CLI regression checks for foundation 1A.
- Exclude new effects, new input fields, tool dispatch, changes to trust or the pinned evidence chain.

## Locked decisions

- Preserve canonical identity, exact input validation and check semantics.

## Recon

- No active bulletins. Ticket 051 demonstrated stable reports for a saved head, one passing claim and one open case. The ARTEX ledger has a separate independent requirement per case plus the assessment.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/replay-coverage.spec.md`

## Log

- 2026-12-17: opened.
