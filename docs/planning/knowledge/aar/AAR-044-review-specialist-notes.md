---
aar: AAR-044-review-specialist-notes
ticket: TICKET-044
pipeline: review-specialist-notes
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 5
---

# AAR-044 — Separate specialist opinions from verified evidence

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-defensive-review-goals-001 | Knowledge register | Yes, preserve declared criteria when evidence changes. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge register | Yes, no assurance without evidence. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge register | Yes, validate each reference in context. |
| PR-scorchkit-external-review-claims-001 | Knowledge register | Yes, distinguish imported assertions from verified checks. |

## What happened

Added independent human and model commentary, citation validation and disagreement groups. The CLI preserves coverage and the plan when notes change.

## Novel findings

Two opposite opinions about a shared inventory can coexist with an unexamined control.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-specialist-notes-001 | Group disagreements by control and exact evidence digest. Do not let commentary alter control decisions. | A reviewer opinion cannot change the outcome of an authenticated check. |

## Effectiveness

5 of 5. The provenance rules kept a confident model assertion out of coverage.
