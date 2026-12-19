---
aar: AAR-061-neutral-manager
ticket: TICKET-061
pipeline: neutral-manager
status: submitted
opened: 2026-12-18
submitted: 2026-12-18
effectiveness: 5
---

# AAR-061 — Keep manager and specialist subagents independent of Codex and Daybreak

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-host-release-001 | Knowledge register and 057 notes | Preserve file and operation verification while changing the package. |
| PR-scorchkit-specialist-round-001 | Knowledge register and panel guide | Keep existing bounded assignments and replay. |

## What happened

Retired the host preference, CLI adapter and live connector. Preserved separate reviewers, independent closure, offline replay and six MCP workflows. Added explicit gap categories without storing provider messages.

## Novel findings

Identical inputs with a different origin have different per-case keys even when every count is identical. A test comparing the entire reconciliation object initially failed for this reason.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-host-migration-001 | Preserve historical scope and compare totals separately from case identity. | Origin is part of the case digest. |

## Effectiveness

5 of 5. The release inventory checks and panel replay tests caught changes in the reviewed bytes and preserved specialist authority. The pre-archive DIFF gate passed all 20 checks with 63.92% line coverage, using synthetic inputs and disposable PostgreSQL. External model behavior remains outside this test.
