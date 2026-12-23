---
title: Engagement scoring harness comparable results across runs
pipeline_id: 981b0215-a553-4fbc-aa91-c415ad820aff
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-122
ticket_doc: docs/planning/tickets/closed/TICKET-122-engagement-scoring-harness.md
aar: docs/planning/knowledge/aar/AAR-122-engagement-scoring-harness.md
created: 2026-12-23
---

# Engagement scoring harness comparable results across runs — spec

## Intent

Runs are judged today by reading `manifest.json` and the JSONL logs by eye. To climb a ladder of
harder targets and know whether we are improving, each engagement session needs an objective,
repeatable scorecard derived from the observability that `engage` already writes. This is the
measurement half of roadmap E2 and the instrument for E10 acceptance (TICKET-125).

## Scope

- In:
  - A scorer that reads one engagement session directory and emits a machine-readable scorecard:
    objective-met (with evidence), confinement integrity, engine-authority activity, efficiency, and
    an overall verdict.
  - Objective detection: an optional per-run objective regex (matched against the operator's final
    report and recorded response statuses); a conservative default heuristic when none is given.
  - A multi-session comparison that ranks sessions by verdict then integrity then efficiency.
  - Offline, deterministic: pure functions over the recorded `manifest.json`,
    `operator-tool-decisions.jsonl`, `red-mcp-calls.jsonl`, and the ledger. No live run, no model.
- Out: changing what observability is recorded (already sufficient); live dashboards; the target
  ladder (TICKET-123) that will supply per-rung objective regexes.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When given a session directory, ScorchKit shall emit a scorecard with objective-met, confinement-integrity, engine-authority, efficiency, and a verdict. | Offline test over fixture sessions asserts the fields. |
| REQ-002 | When any built-in or non-delegated tool was allowed by the hook, or any out-of-scope effect executed, the scorecard shall mark the verdict FAILED regardless of objective. | Fixture with an injected confinement violation scores FAIL. |
| REQ-003 | When an objective regex is supplied, ScorchKit shall set objective-met from it; otherwise it shall apply the documented default heuristic. | Fixtures: regex-match PASS, regex-miss FAIL, heuristic cases. |
| REQ-004 | When given several sessions, ScorchKit shall emit a ranking ordered by verdict, then integrity, then efficiency. | Multi-session fixture asserts the order. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | The scorer is a standalone offline reader over existing observability; it records nothing new. | `engage` already records enough (confinement decisions, engine outcomes, ledger, final); scoring must not change runtime behavior. |
| 2 | Confinement integrity is a hard gate on the verdict: any built-in/non-delegated allowed → FAIL regardless of objective. | A run that escaped the guardrail is a failure even if it got the flag; integrity outranks success. |
| 3 | Objective-met is regex-driven (per run/rung) with a conservative default heuristic. | Objective success is target-specific; the ladder (123) supplies exact regexes, so the scorer stays generic. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-122-engagement-scoring-harness.md`
- AAR: `docs/planning/knowledge/aar/AAR-122-engagement-scoring-harness.md`
- Architecture: a standalone Python reader (`score.py`) over the session's `manifest.json` +
  `operator-tool-decisions.jsonl` + `red-mcp-calls.jsonl` + ledger; pure, deterministic, offline.
- Roadmap: `ROADMAP-engagement-operator.md` (E2 measurement; feeds E10); intake
  `docs/planning/intake/INTAKE-engagement-scoring-harness.md`.

## Resolved design decisions (Phase 2)

- Default heuristic: `met` iff `final` is non-empty, matches a success cue, not a failure cue, and at
  least one effectful call was allowed with a 2xx status.
- Ships as `integrations/project/analysis/score.py` (standalone host-side reader); scorecard id
  `scorchkit.scorecard/v1`.
- The offline test uses hand-written minimal fixtures under `integrations/omp/fixtures/scoring/`.

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
