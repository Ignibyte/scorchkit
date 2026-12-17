---
aar: AAR-058-standalone-decisions
ticket: TICKET-058
pipeline: standalone-decisions
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-058 — Decide whether Guardana and AgentShield improve the local review workflow

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-host-release-001 | Knowledge register | Compare the measured skill files with a separately pinned release. |
| PR-scorchkit-evidence-coverage-001 | Knowledge register | Account for input coverage and a terminal record. |
| PR-scorchkit-producer-withdrawal-001 | Knowledge register | Distinguish verified identity from a distribution label. |
| PR-scorchkit-private-handoff-001 | Knowledge register | Report bounded results without copying paths or literal values. |
| PR-scorchkit-external-review-claims-001 | Knowledge register | External opinions cannot clear controls. |

## What happened

Recorded two repeatable comparisons against the native Stop and the release manifest. Guardana recognized a denied or late authorization in a purpose-built trace. None of the current review records supplied the underlying action stream. AgentShield detected a separate settings conflict but gave the same release signal when a required skill was missing. Both readers were excluded. Base operation passed after cleanup.

The [validation notes](../../pipeline/completed/standalone-decisions.notes.md) record the commands.
Pre-archive DIFF on Git base `55e25924c5e2` verified worktree
`aae1b88d457dbc710e9e9328188aa729d788debbc3338c93509b835bf855f905`.

## Novel findings

A missing recording dimension can produce an empty findings list, no unverified entries and nine skipped rules. The two inspection formats returned success despite that missing dimension. A configuration report could also count one file and still miss a missing handler.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-reader-admission-001 | Compare supplied records and their exact coverage against the current workflow before admitting an optional reader. Exercise empty and contradictory controls alongside the positive case. | A tool can detect an issue on a recording the host never produces. A score can remain constant after removing necessary files. |



## Effectiveness

5. The prior evidence inventory rule led to measuring the actual dimensions, file paths and case counts before interpreting the exit status. Neither external result changes the formal outcome.
