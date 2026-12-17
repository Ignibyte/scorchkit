---
aar: AAR-045-review-stop-records
ticket: TICKET-045
pipeline: review-stop-records
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 5
---

# AAR-045 — Preserve unresolved questions when a review session stops

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-defensive-review-goals-001 | Knowledge register | Yes, preserve declared criteria when evidence changes. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge register | Yes, no assurance without evidence. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge register | Yes, validate each reference in context. |
| PR-scorchkit-external-review-claims-001 | Knowledge register | Yes, distinguish imported assertions from verified checks. |

## What happened

Added immutable review snapshots with single, replayable end, interruption or timeout notices. The report preserves disagreements, missing evidence and outstanding outcomes through a stop.

## Novel findings

A valid end notice can accompany a missing citation and a disagreement.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-stop-records-001 | Bind stop notices to a saved snapshot. Deduplicate identical notifications without completing unresolved controls. | An ended conversation cannot establish completed control coverage. |

## Effectiveness

5 of 5. Reusing exact revision identity kept stale stops from carrying forward.
