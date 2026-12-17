---
aar: AAR-041-defensive-review-goals
ticket: TICKET-041
pipeline: defensive-review-goals
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 5
---

# AAR-041 — Define measurable control goals for offline evidence reviews

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-explicit-negative-coverage-001 | Ledger and register | Yes. Missing reports must leave gaps visible. |
| PR-scorchkit-managed-criterion-001 | Managed review and register | Yes. A package count only answers an inventory question. |
| PR-scorchkit-review-evidence-ownership-001 | Ledger and register | Yes. Bind the decision to the exact project and revision. |
| PR-scorchkit-external-review-claims-001 | Ticket 040 and register | Yes. Keep external claims separate from independent verification. |

## What happened

Added the offline review-controls command, scope and requirement types, fixed exclusion vocabulary, plan pin, synthetic release policy, CLI scenarios and guide. No persistent service or change to the existing review readers.

## Novel findings

An empty findings page and three valid inventory descriptions leave all four security questions unexamined.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-defensive-review-goals-001 | Bind review obligations before measuring availability. Preserve excluded questions with their reasons. | Availability must never define the required policy. |

## Effectiveness

5 of 5. Scope pins and empty-record cases caught the distinction between an inventory answer and control evidence.
