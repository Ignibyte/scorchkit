---
aar: AAR-046-review-fix-independence
ticket: TICKET-046
pipeline: review-fix-independence
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 5
---

# AAR-046 — Require independent evidence for remediation decisions

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-defensive-review-goals-001 | Knowledge register | Yes, preserve declared criteria when evidence changes. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge register | Yes, no assurance without evidence. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge register | Yes, validate each reference in context. |
| PR-scorchkit-external-review-claims-001 | Knowledge register | Yes, distinguish imported assertions from verified checks. |

## What happened

Reused the existing saved projection adapter and event replay for review-controls. Added independent, signed remediation history, retained the original status and carried outstanding cases into the session record.

## Novel findings

A provider-closed case can require remediation after a later signed failure.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-fix-independence-001 | Verify the original change and attested identities before counting a separate approval. Keep subsequent contradictory results visible. | A mathematically consistent check can describe a different revision or a self-review. |

## Effectiveness

5 of 5. The original saved-case and issuer pin rules gave us an unambiguous reference for the signed follow-up.
