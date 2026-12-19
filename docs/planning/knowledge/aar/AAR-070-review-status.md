---
aar: AAR-070-review-status
ticket: TICKET-070
pipeline: review-status
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-070 — Share approved offline status and compare saved interpretations

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-saved-reconciliation-001 | Ticket 069 | Use the saved case set and outstanding controls independently, including after Stop. |
| PR-scorchkit-reader-admission-001 | Ticket 058 | Use the accepted plan and complete snapshot to match an interpretation. |
| PR-scorchkit-blue-rehearsal-001 | Ticket 066 | Distinguish a catalog entry, an unrelated reply and an observed answer on a particular record. |

## What happened

Added an allowlist projection for the existing control reader. The operator can compare two saved interpretations, withhold a changed view and account for usage separately from the evidence. Both examples are usable with neither model online.

## Novel findings

Replacing a cited artifact can leave every displayed count unchanged. The sharing decision must still change. A cumulative subset can also grow faster than the total, causing a decrease in its remainder.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | An approval for the visible text alone could outlive its evidence. Subset totals could conceal a counter reset. | Status CLI replay, independent inspection |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-status-001 | Bind approval to the private snapshot and both public renderings. Compare each cumulative subset and its remainder before reporting a change. | Safe totals cannot establish record identity or the continuity of an accounting period. |

## Effectiveness

Two valid records with identical displayed headings and counts required separate approvals. Both derived token counters now detect inconsistent changes across an intermediate sample with no subset. All public scenarios and both examples passed.
