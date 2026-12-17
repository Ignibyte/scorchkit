---
aar: AAR-056-private-review-context
ticket: TICKET-056
pipeline: private-review-context
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-056 — Protect private handoffs and explain dated local advisory context

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-public-evidence-revalidation-001 | Knowledge register | Check raw JSON, rendered HTML, embedded records and safe replays for residual markers. |
| PR-scorchkit-review-coverage-report-001 | Knowledge register | Keep historical evidence intact and reject reliance on superseded inputs. |
| PR-scorchkit-review-input-coverage-001 | Knowledge register | A package count alone cannot establish a match. |
| PR-scorchkit-signed-repair-scope-001 | Knowledge register | Priority context must not revise an independent disposition. |

## What happened

Added bounded read-only retention and local catalog annotations. The retained artifact inventory, active review and missing entries can each independently hold cleanup. The example moves one package review from baseline to elevated, then to unknown on expiry. Scanner severity, case decisions and Stop are unchanged.

The [validation notes](../../pipeline/completed/private-review-context.notes.md) record the commands.
Pre-archive DIFF on Git base `55e25924c5e2` verified worktree
`47993b2ce6a98c3c85c1136cab1a0f75542878e8dc54f7eaecf14832a449eef9`.

## Novel findings

The private report includes a full JSON copy. Scrubbing visible HTML alone would leave an embedded copy unchanged. The report now derives both views from normalized text. Bulletin priority is explanatory context only.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-private-handoff-001 | Normalize private text before deriving identities or rendering any copy. Hold retention on uncertain inventory or activity and keep dated context outside proof. | An embedded record can leak what the page conceals. A missing listing cannot establish a negative decision. |



## Effectiveness

5. Redaction guidance prompted a second pass through both exports and a check that earlier superseded opinions receive identical handling.
