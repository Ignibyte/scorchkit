---
title: TICKET-122-engagement-scoring-harness
status: done
ticket_number: 122
type: feature
created: 2026-12-23
closed: 2026-12-23
intake:
pipeline_spec: docs/planning/pipeline/completed/engagement-scoring-harness.spec.md
---

# Engagement scoring harness comparable results across runs

## Summary

A standalone offline scorer that turns one engagement session's observability into a structured
scorecard (objective-met, confinement integrity, engine authority, efficiency, verdict), plus a
multi-session ranking.

## Why

Runs are judged by eye today. Climbing a ladder of harder targets needs objective, comparable scores
so improvement is measurable, not vibes (roadmap E2; instrument for E10/TICKET-125).

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When given a session directory, ScorchKit shall emit a scorecard with objective-met, confinement-integrity, engine-authority, efficiency, and a verdict. | Offline test over fixtures. |
| REQ-002 | When a built-in/non-delegated tool was allowed or an out-of-scope effect executed, the verdict shall be FAILED regardless of objective. | Violation fixture scores FAIL. |
| REQ-003 | When an objective regex is supplied it drives objective-met; otherwise the default heuristic applies. | Regex/heuristic fixtures. |
| REQ-004 | When given several sessions, ScorchKit shall rank them by verdict, then integrity, then efficiency. | Multi-session fixture. |

## Scope

- In: offline scorer over existing observability; scorecard schema; objective regex + default heuristic; multi-session ranking; fixtures + gated test.
- Out: new observability fields; dashboards; the ladder's per-rung regexes (TICKET-123).

## Locked decisions

- Standalone offline reader; records nothing new.
- Confinement integrity is a hard gate on the verdict (escape = FAIL even if objective met).
- Objective-met is regex-driven with a conservative default heuristic.

## Recon

- Observability schema is known from TICKET-120/121 live runs: manifest has tool_calls/allowed/denied/rejected/errored, confinement_allowed/blocked, operator_allowlist, activity[], ledger_runs, final; `operator-tool-decisions.jsonl` has allowed/blocked per tool; `red-mcp-calls.jsonl` has per-call outcome/status/ledger.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/engagement-scoring-harness.spec.md`

## Log

- 2026-12-23: opened.
