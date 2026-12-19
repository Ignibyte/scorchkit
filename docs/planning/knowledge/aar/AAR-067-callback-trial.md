---
aar: AAR-067-callback-trial
ticket: TICKET-067
pipeline: callback-trial
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-067 — Observe trusted host callbacks on a synthetic review

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-check-001 | Ticket 065 | Compare the same review before and after a callback. |
| PR-scorchkit-host-release-001 | Host readiness | Distinguish configured, trusted and observed events. |

## What happened

Observed all three enabled and trusted callbacks. A child changed the child flag without closing its parent. A terminal notice closed the registered session with gaps. A separate interruption was preserved. All three final reads matched their respective repeats.

## Novel findings

The installed host associated the child event with the child thread. The parent registration held its turn digest. The completed wait event had no receiver IDs or returned states in the observed trial.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | A check expecting the wait item to identify a particular child failed. | Installed child session |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-callback-trial-001 | Match a child callback to its activity and stored turn digest. Inspect parent termination independently. | A successful wait alone may omit the child identity. |

## Effectiveness

Release and lifecycle checks isolated an observation error while preserving the original callback contract. The local test now checks the two digests and raw text exclusion.
