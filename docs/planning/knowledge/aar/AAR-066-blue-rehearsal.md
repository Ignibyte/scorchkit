---
aar: AAR-066-blue-rehearsal
ticket: TICKET-066
pipeline: blue-rehearsal
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-066 — Check a defensive Daybreak reading against a saved review

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-rehearsal-labels-001 | Tickets 063 and 065 | Name the input, its result and the limits of each observation together. |
| PR-scorchkit-evidence-coverage-001 | Saved findings and model analysis contracts | Compare complete source totals before interpreting a reported pass. |

## What happened

The CLI completed an opt-in text comparison. All nine fields agreed with the saved reader. The independent before and after reports remained reproducible. The operator subsequently requested a roadmap for OMP as conversational manager and a separate Daybreak reading.

## Novel findings

Local model discovery, the result of a text turn and an advisory about protected records describe different things. No single one can stand in for all three.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Model presence could be read as permission to see protected data. | Client eligibility and the separate access advisory |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-blue-rehearsal-001 | Record model availability, observed output and data access separately. | A model catalog cannot establish access to a particular report. |

## Effectiveness

Separating the two input snapshots and replaying both retained heads made it possible to reject seven counterexamples without another provider request.
