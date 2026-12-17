---
aar: AAR-042-review-input-coverage
ticket: TICKET-042
pipeline: review-input-coverage
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 5
---

# AAR-042 — Explain which retained inputs can answer each review question

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-defensive-review-goals-001 | Knowledge register | Yes, preserve declared criteria when evidence changes. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge register | Yes, no assurance without evidence. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge register | Yes, validate each reference in context. |
| PR-scorchkit-external-review-claims-001 | Knowledge register | Yes, distinguish imported assertions from verified checks. |

## What happened

Added digest-indexed descriptor matches to review-controls. Source presence, inventory format support and control eligibility are separate. Name hashes allow comparison without emitting the supplied names.

## Novel findings

A name can repeat with different digests, and a matching format only describes eligibility.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-input-coverage-001 | Index saved input matches by digest and keep source availability separate from inventory compatibility. | File names are neither identities nor capabilities. |

## Effectiveness

5 of 5. Reusing the inventory coverage boundary kept candidate matches separate from achieved controls.
