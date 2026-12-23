---
aar: AAR-122-engagement-scoring-harness
ticket: TICKET-122
pipeline: engagement-scoring-harness
status: submitted
opened: 2026-12-23
submitted: 2026-12-23
effectiveness: 4
---

# AAR-122 — Engagement scoring harness comparable results across runs

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| TICKET-120/121 live runs | the observability we will score | Yes — manifest + decisions + red-mcp-calls + ledger already carry objective (final), confinement (allowed/blocked), engine authority (denied/rejected), and efficiency (tool_calls/ledger_runs). Scoring needs no new recording. |
| `ROADMAP-engagement-operator.md` (E2/E10) | roadmap case-file + acceptance | Yes — frames the scorer as the measurement instrument that makes the ladder (123) and acceptance (125) objective. |
| `PR-scorchkit-operator-tool-confinement-001` | 120 prevention rule | Yes — defines what a confinement violation is (a built-in/non-delegated tool allowed), which the scorecard treats as a hard FAIL. |

## What happened

- Added `analysis/score.py`: an offline, dependency-free scorer that turns one session's observability
  into a `scorchkit.scorecard/v1` document (objective-met, confinement integrity, engine authority,
  efficiency, verdict) and ranks sessions with `--compare`.
- Confinement integrity is a hard gate on the verdict: a run that let a built-in/non-delegated tool
  through FAILS even if it got the artifact. Objective-met is regex-driven with a conservative
  default heuristic.
- Validated on fixtures for every verdict path and on the real juice-operator session (PASS).

## Novel findings

- The observability `engage` already writes is sufficient to score runs objectively with no new
  recording - the case-file (E2) can be a read-model over it rather than a second source of truth.
- Ranking three outcomes (PASS / objective-miss / confinement-violation) makes the "integrity
  outranks success" rule concrete and testable, which is exactly what the ladder needs.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

4 — recalled knowledge set the shape: knowing (from 120/121 runs) exactly which observability fields exist meant the scorer is a pure read-model with no new recording, and PR-scorchkit-operator-tool-confinement-001 defined the hard-gate. The verdict/ranking rules were new design, so not a 5.
