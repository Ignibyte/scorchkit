---
aar: AAR-047-review-coverage-report
ticket: TICKET-047
pipeline: review-coverage-report
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 5
---

# AAR-047 — Show decision history and unanswered control questions

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-defensive-review-goals-001 | Knowledge register | Yes, preserve declared criteria when evidence changes. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge register | Yes, no assurance without evidence. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge register | Yes, validate each reference in context. |
| PR-scorchkit-external-review-claims-001 | Knowledge register | Yes, distinguish imported assertions from verified checks. |

## What happened

Added static HTML and matching JSON reports for retained evidence, decisions, unresolved questions and independent review history. Shared the managed inventory citation algorithm, kept package counts separate from proof, and linked replaced inputs to checks and notes. Updated examples, the operator guide and roadmap. Inspection found and corrected a cross-build reassessment error before validation.

## Novel findings

A wrong-build claim still needs a historical link. Superseding its inventory initially downgraded another build's verified pass.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-coverage-report-001 | Link every historical citation, but invalidate a current pass only when that decision relied on replaced evidence. | Showing an obsolete signed pass as current or an inventory count as assurance would mislead the reader. |

## Effectiveness

5 of 5. The coverage and ownership rules exposed the difference between a historical citation and a dependency of the current pass.
