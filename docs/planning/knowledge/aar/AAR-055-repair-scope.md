---
aar: AAR-055-repair-scope
ticket: TICKET-055
pipeline: repair-scope
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-055 — Bind dated independent retests to each part of a declared repair

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-fix-independence-001 | Knowledge register | Reject foreign revisions and keep contradictory retests open. |
| PR-scorchkit-current-claim-counts-001 | Knowledge register | Separate current verified parts from historical attempts. |
| PR-scorchkit-handoff-history-001 | Knowledge register | New evidence binds its predecessor while preserving earlier records. |

## What happened

Added opt-in repair scopes to the saved case reader with separate checked and independently confirmed counts. An author-only result is insufficient. The reader preserves the original observations, exclusions and report digest throughout a later failure.

The [validation notes](../../pipeline/completed/repair-scope.notes.md) record the commands.
Pre-archive DIFF on Git base `55e25924c5e2` verified worktree
`30bdabde98c7f55e4d83ebbb9ae021a387e54c87aa225db7f33d2ab819873ce3`.

## Novel findings

The signature for one part must bind the entire original declaration. Otherwise removing an unexamined part could make a limited confirmation look complete. The earlier history head alone does not commit to that new declaration.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-signed-repair-scope-001 | Sign the complete repair scope ID alongside the individual part and retain a failure on the affected revision. | A narrower declaration or a second pass after a failure must not displace missing or adverse evidence. |



## Effectiveness

5. Using the existing independence and history rules protected current decisions while retaining the original evidence byte for byte.
