---
aar: AAR-043-review-control-evidence
ticket: TICKET-043
pipeline: review-control-evidence
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 5
---

# AAR-043 — Evaluate saved control tests against the declared policy

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-defensive-review-goals-001 | Knowledge register | Yes, preserve declared criteria when evidence changes. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge register | Yes, no assurance without evidence. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge register | Yes, validate each reference in context. |
| PR-scorchkit-external-review-claims-001 | Knowledge register | Yes, distinguish imported assertions from verified checks. |

## What happened

Added typed external cases, independent issuer key verification and deterministic per-control conclusions. Existing plans retain their identity unless release metadata is added.

## Novel findings

A passing suite in the synthetic record contained a failing sign-out case.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-control-evidence-001 | Verify complete case sets against an independently pinned issuer and exact plan before accepting a reported pass. | A self-declared issuer or passing summary can conceal incomplete evidence. |

## Effectiveness

5 of 5. The external evidence rule caught the need to separate the issuer key from the supplied document.
