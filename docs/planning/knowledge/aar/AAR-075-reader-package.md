---
aar: AAR-075-reader-package
ticket: TICKET-075
pipeline: reader-package
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-075 — Install and recover a signed local OMP reader on Apple silicon

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-application-001 | Ticket 073 | Exercise the installed terminal in separate project locations. |
| PR-scorchkit-host-release-001 | Ticket 057 | Check actual role bytes and application identity together. |
| PR-scorchkit-release-target-header-binding-001 | Ticket 026 | Verify the native executable format and architecture. |
| PR-scorchkit-restore-integrity-before-effect-001 | Ticket 026 | Verify the previous release immediately before switching back. |

## What happened

Qualified signed local installation under disposable home directories with and without a prior native chat command. The installed sample reopened after changing versions and reinstalling. Original records remained unchanged.

## Novel findings

A valid staged copy is only the first part of a safe installation. The command links and shell state must remain recoverable separately. A single rollback test misses a reversal that corrupts the earlier chain.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Interrupting initial activation could leave incomplete links. A changed pending version could block recovery of the old command. Repeated rollback could bring back the very version just removed. | Independent inspection and public installer tests |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-reader-package-001 | Interrupt a copy, rehearse partial link and removal states, roll back twice, then reopen the actual sample. Restore only commands whose ownership is established. | Preparation, first registration, later upgrades and uninstall each change different files. |

## Effectiveness

The application survived a forced stop during staging, two partial-state rehearsals, repeated rollback and reinstalls. Tests exercised native commands and real OMP on one Mac. A prepared owner account and separately observed live readings remain part of final qualification.
