---
aar: AAR-109-blue-status
ticket: TICKET-109
pipeline: blue-status
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-109 — Show changes and export a private evidence report

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-status-001 | Earlier status reader | Bind every output and the private snapshot even when counts match. |
| PR-scorchkit-private-handoff-001 | Knowledge index | Use typed values and a retention hold by default. |
| PR-scorchkit-governing-retest-001 | B14 | Separate initial proof from current reliance. |
| PR-scorchkit-status-windows-001 | Display checks | Compare actual terminal and browser outputs against the same decision. |

## What happened

A manager can trace a change to its citation, compare a prior plan, see required evidence and read the next handoff. Sharing uses a separate, smaller projection. The service binds approved renderings to a specific audience and checks authorization anew. Prior receipts survive expiry. Offline display is optional and cannot withdraw existing copies.

## Novel findings

An absent prior release selector and a request for the same release have different meanings. A stale comparison can appear internally consistent if both sides of a test use different releases.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-explicit-status-baseline-001 | Two managed reviews of the same release inherited changes from a preceding deployment. | B15 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-explicit-status-baseline-001 | Preserve the exact prior review and release, even when release identities coincide. Compare missing evidence separately from equal citations. | A default predecessor is useful only when no other baseline was selected. |

## Effectiveness

5 out of 5. Independent inspection identified an ambiguous baseline and date semantics. The real terminal and constrained browser rendered the same authorized decisions.
