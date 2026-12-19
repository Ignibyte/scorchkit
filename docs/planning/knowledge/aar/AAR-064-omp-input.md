---
aar: AAR-064-omp-input
ticket: TICKET-064
pipeline: omp-input
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-064 — Keep ordinary text local in the OMP review panel

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-omp-worker-001 | Ticket 062 and host architecture | Test actual OMP behavior with network restrictions intact. |

## What happened

A question in the offline panel triggered five retries. OMP 19.8.4 expected
a boolean `handled` field. The panel now consumes ordinary text and unknown
commands locally while passing `/scorch` and the native quit commands through.

## Novel findings

The command-only test had missed the chat path. A misspelled command took that
same path. Repeated exits also exposed a cleanup race with the predictive
typing helper in the disposable home.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| Input dispatch | Plain text and a misspelled command reached the blocked provider. | Installed tmux session |
| Cleanup | A private directory could persist after the terminal exited. | Final directory assertion |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-omp-input-001 | Send plain text, a typo and a valid command to the installed panel. Check cleanup after exit. | Command-only tests miss accidental chat turns and background helpers. |

## Effectiveness

The installed test now checks local reminders on each restart, completes a
synthetic round, compares the report with Rust and checks temporary directory
cleanup. All 21 validation checks passed before archival.
