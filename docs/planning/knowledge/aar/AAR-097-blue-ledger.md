---
aar: AAR-097-blue-ledger
ticket: TICKET-097
pipeline: blue-ledger
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-097 — Link project questions to evidence and resume interrupted work

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-exploration-requirements-never-grants-001 | Exploration contract | Keep readiness inert. Recheck worker grants separately. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge index and team history | Retain producer and exact occurrence when hashes repeat. |
| PR-scorchkit-explicit-negative-coverage-001 | Coverage rules | Leave untested controls open. |
| PR-scorchkit-worker-lifetime-001 | B03 receipts | Handle incomplete and expired attempts in the existing project history. |

## What happened

The release projection derived one proven count and retained the three missing controls. The second client recovered a paused or interrupted review, including the allowance already consumed. Replayed IDs did not redispatch. A later authenticated observation could resolve an earlier unsuccessful attempt.

## Novel findings

A current time limit and the reason a review already stopped answer different questions. Keep missing coverage visible after expiry and retain the active deadline for each action.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-review-stop-reason-001 | A fresh read after expiration could replace a prior no-work or exhausted-count stop with the later time limit. | Independent inspection of B04 stop ordering. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-stop-reason-001 | Preserve the prior terminal cause and expose expiration separately. Exercise a stopped review after the deadline and an in-flight step crossing it. | A second client needs the original reason and the current eligibility decision. |

## Effectiveness

5 out of 5. The explicit coverage rules prevented a package count from resolving controls. Review added historical snapshot validation, project-level capacity and a second expired-state assertion.
