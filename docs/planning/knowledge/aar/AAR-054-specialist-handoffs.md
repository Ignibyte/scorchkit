---
aar: AAR-054-specialist-handoffs
ticket: TICKET-054
pipeline: specialist-handoffs
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-054 — Reconcile incomplete rounds and preserve specialist reassignment history

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-specialist-round-001 | Knowledge register | Reserve the original set, successor replies and history in the bounded ledger. |
| PR-scorchkit-coordinated-review-001 | Knowledge register | Preserve higher-priority adverse work and strict Stop replay. |
| PR-scorchkit-current-claim-counts-001 | Knowledge register | Count current responses separately from historical records. |

## What happened

Added explicit role progress, interruption reasons and bounded reassignment history. The prior note remains linked to its evidence but leaves the current reply and disagreement counts. Sibling IDs remain stable. A fresh closing assignment is required after a change.

The [validation notes](../../pipeline/completed/specialist-handoffs.notes.md) record the commands.
Pre-archive DIFF on Git base `55e25924c5e2` verified worktree
`ae7e29648ca8165112b33f8836729ed2eb32cb35f4856e9e42168e827a0dc568`.

## Novel findings

A handoff can have a complete two-row export, three of four specialists and no independent proof. Each requires a distinct decision. An earlier reviewer is ineligible to close even after their opinion has been superseded.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-handoff-history-001 | Bind a successor to its prior assignment, normalized opinion and reason. Preserve other assignments and exclude superseded opinions from the current tally. | Reassigning a single review must prevent stale returns without discarding valid sibling work. |



## Effectiveness

5. A frozen base, reserved note capacity and the earlier separation of current counts from history made restart and reassignment compatible.
