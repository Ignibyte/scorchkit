---
aar: AAR-052-replay-coverage
ticket: TICKET-052
pipeline: replay-coverage
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-052 — Explain saved review replay and remaining case coverage

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-evidence-coverage-001 | Knowledge register | Keep incomplete inputs visible. |
| PR-scorchkit-external-review-claims-001 | Knowledge register | Supplied checks remain hints. |

## What happened

Added a derived, deterministic reconciliation summary to the saved reader and its terminal output. The existing worked case still has one reported pass and one open request.

The [validation notes](../../pipeline/completed/replay-coverage.notes.md) record the commands.
Pre-archive DIFF on Git base `55e25924c5e2` verified worktree
`68c71968d3aa44e97e9e74de9eb482fcb04727e6aa315c247bc91d4f553c1264`.

## Novel findings

Two distinct cases can legitimately share one source digest. An accepted record, a current passing claim and an independently established result describe three different things.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-current-claim-counts-001 | Count current case outcomes separately from historical decisions and distinct observation digests. | A later failure or a new change supersedes an earlier claim without removing history. |



## Effectiveness

5. The earlier coverage rule led to explicit checks for an empty export and separate claims and proof counts.
