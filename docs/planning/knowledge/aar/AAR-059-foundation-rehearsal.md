---
aar: AAR-059-foundation-rehearsal
ticket: TICKET-059
pipeline: foundation-rehearsal
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-059 — Prove the complete synthetic review and independent repair replay before product use

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-host-release-001 | Knowledge register | Measure a new installation under the pinned release. |
| PR-scorchkit-reader-admission-001 | Knowledge register | Run without the two excluded tools. |
| PR-scorchkit-specialist-round-001 | Knowledge register | Pin each assignment to the current skill and immutable record. |
| PR-scorchkit-handoff-history-001 | Knowledge register | Preserve exact replies and bind the closing result. |
| PR-scorchkit-review-stop-records-001 | Knowledge register | Compare the checkpoint with the same terminal snapshot across hosts. |
| PR-scorchkit-signed-repair-scope-001 | Knowledge register | Preserve the original report while reconciling multiple retests. |

## What happened

The release maintainer used one nonempty synthetic export and a pinned four-control plan. Four distinct specialist sessions and a separate closing session returned opinions. The manager registered the retained snapshot with the trusted host. Stop and two restarts preserved one verified pass, one reported failure, two controls without checks and two open cases. Both hosts repeated the same decision. Two retests confirmed a synthetic repair on a separate revision. A third reopened one part. The earlier snapshots and the original report still replayed.

The [validation notes](../../pipeline/completed/foundation-rehearsal.notes.md) record the commands.
Pre-archive DIFF on Git base `55e25924c5e2` verified worktree
`c61842c01810e8278fd9de8051d8bbc56156e7abe96866ba3233249af8cb7ac5`.

## Novel findings

Closing commentary suggested missing history even though the collection recorded a completed run. An opinion also lacked the signature context available to the manager. Rechecking the underlying count and issuer status on both hosts preserved the recorded failure and avoided treating a narrow observation as a broader result.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-foundation-replay-001 | Replay the retained decision after a closeout, after independent verification and after one contradictory retest. Assert each affected part, the open count and the older checkpoint separately. | Unchanged totals can conceal a wrong-part decision. A coherent summary can omit a recorded fact. |



## Effectiveness

5. Keeping the panel, the issuer and the Stop distinct made the unsupported history statement visible. The published scenario exercises the same decision boundaries with simulated opinions and notices, without needing an external service.
