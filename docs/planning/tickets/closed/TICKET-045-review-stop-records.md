---
title: TICKET-045-review-stop-records
status: done
ticket_number: 045
type: feature
created: 2026-12-16
closed: 2026-12-16
intake: docs/planning/intake/INTAKE-review-stop-records.md
pipeline_spec: docs/planning/pipeline/completed/review-stop-records.spec.md
---

# Preserve unresolved questions when a review session stops

## Summary

Capture end-of-review, interruption and timeout notices as auditable checkpoints. Show the unresolved questions and explicit reason. This is a recording boundary only. No automatic re-prompting, agent creation or resumption.

## Why

A conversation can finish while evidence is missing. A duplicate notification can distort the timeline.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a review ends with a missing citation, ScorchKit shall retain the unresolved question in the saved checkpoint. | End a synthetic review without the citation and reopen it read-only. |
| REQ-002 | When the same stop notice arrives twice, ScorchKit shall retain only one checkpoint. | Replay the notice after a process restart. |
| REQ-003 | When the operator interrupts a review, ScorchKit shall preserve the last accepted revision without issuing further work. | Inspect the local event history after an interruption fixture. |
| REQ-004 | When a host omits a stop notice, ScorchKit shall leave the incomplete review visibly unfinished. | Reopen a fixture after an abrupt exit. |

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Locked decisions

Record one terminal checkpoint per supplied review snapshot. Treat missing notices as unfinished.

## Recon

The 044 notes use stable identities. The 037 retry rule and 036 ledger require replay safety and explicit gaps. A stop event has no execution authority.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-stop-records.spec.md`

## Log

- 2026-12-16: opened.
