---
title: INTAKE-progressive-acceptance-run
status: candidate
created: 2026-12-23
ticket:
pipeline_spec:
---

# Progressive acceptance run (climb the ladder until satisfied)

Realizes roadmap **E10 — End-to-end acceptance**. Depends on
[[INTAKE-operator-autonomous-loop]], [[INTAKE-engagement-scoring-harness]],
[[INTAKE-practice-target-ladder]], and, as needs arise, [[INTAKE-red-tool-catalogue-growth]].

## Problem or opportunity

With a generic operator, a scorer, and a target ladder in place, we need the actual exercise: run the
operator against each rung from easiest to hardest, score every run, and decide — rung by rung —
whether behavior is good enough or whether a gap (persona, tool, enforcement) must be fixed before
advancing. This is where "run it and see the results until we are satisfied" lives.

## Proposed outcome

A documented, repeatable acceptance pass: for each rung, bring up the target, run the confined
operator, capture the scorecard, and record pass/adapt/fail with the evidence. Gaps found become
focused follow-up tickets (loop, tool, or enforcement). The deliverable is a results log across the
ladder plus a go/iterate decision per rung, ending when the top rung passes to our satisfaction.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When run against a rung, ScorchKit shall produce a scorecard and a recorded pass/adapt/fail decision with linked observability. | Results log entry per rung. |
| REQ-002 | While a rung fails on confinement or scope integrity, the run shall halt escalation until the gap is fixed. | No advance past an integrity failure. |
| REQ-003 | When the top rung passes, ScorchKit shall record a summary across all rungs. | Final cross-ladder summary present. |

## Scope notes

- In: orchestrated runs across the ladder, per-rung results + decisions, cross-ladder summary, spinning off gap tickets.
- Out: building the operator/scorer/ladder/tools themselves (their own tickets); any uncontained or unauthorized target.
