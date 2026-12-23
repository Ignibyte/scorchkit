---
title: INTAKE-engagement-scoring-harness
status: candidate
created: 2026-12-23
ticket:
pipeline_spec:
---

# Engagement scoring harness (comparable results across runs)

Realizes roadmap **E2 — Engagement case file + feedback loop** (the measurement half) and feeds
**E10 — End-to-end acceptance**.

## Problem or opportunity

Today a run is judged by reading `manifest.json` and the JSONL logs by eye. To run progressively
harder VMs and know whether we are improving, each engagement needs a repeatable, objective score
derived from the observability that already exists (`manifest.json`, `red-mcp-calls.jsonl`,
`operator-tool-decisions.jsonl`, the attested ledger).

## Proposed outcome

A command that reads one engagement session and emits a structured scorecard: objective met (y/n and
the evidence, e.g. JWT length/claims), tool-call count and efficiency, strict scope adherence
(zero out-of-scope or engine-denied effects), confinement integrity (zero built-in/non-delegated
calls allowed), and anomalies. Scorecards are comparable across targets so a ladder produces a
trend, not prose. Optionally a summary across multiple sessions.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When given an engagement session directory, ScorchKit shall emit a machine-readable scorecard with objective-met, step count, scope-adherence, and confinement-integrity fields. | Run the scorer over the juice-operator session; assert fields. |
| REQ-002 | When any built-in or non-delegated tool was allowed, or any out-of-scope effect occurred, the scorecard shall mark confinement/scope as FAILED regardless of objective. | Synthetic session fixtures with an injected violation. |
| REQ-003 | When given several sessions, ScorchKit shall emit a comparison ranking them by objective and integrity. | Multi-session fixture. |

## Scope notes

- In: a scorer over existing observability, scorecard schema, multi-session summary, test fixtures.
- Out: changing what observability is recorded (already sufficient), live dashboards.
