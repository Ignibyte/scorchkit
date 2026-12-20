---
aar: AAR-074-review-ci
ticket: TICKET-074
pipeline: review-ci
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-074 — Restore the native CI checks required for the saved review application

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-target-inactive-mutation-files-001 | Ticket 023 | Keep platform-specific runtime verification on native runners. |
| PR-scorchkit-release-toolchain-effect-pin-001 | Ticket 026 | Select the toolchain for each build explicitly. |
| PR-scorchkit-expected-failure-transition-proof-001 | Ticket 026 | Keep the intentional database failure and verify the committed marker. |
| PR-scorchkit-gate-sequential-cargo-001 | Constitution | Run Cargo commands sequentially. |

## What happened

Reproduced the dependency tool installation on a compatible compiler and checked the project remained on Rust 1.96.0. Preserved the restore rehearsal and every file-type check. The new CI path verifies its three client programs.

## Novel findings

Runner tool defaults differed from the product compiler and the PostgreSQL service. Compiling only an inactive platform branch also left a fake fallible check.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | The previous hosted tests stopped at a PostgreSQL restore setting the server did not know. Two other jobs could not build the dependency checker, and Windows rejected six warnings. | GitHub Actions run 50527126178 for 324106f |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-ci-001 | Verify backup client major versions at the job boundary and build a newer checker with an explicitly selected compiler independent of the product. | A tool installed by the runner can change even while the service and the source tree stay fixed. |

## Effectiveness

The fresh tool build, separate compiler check, matched clients and disposable restore passed on the Mac. The workflow retains Windows warnings as errors. The release acceptance record still needs the results from the hosted run on the new commit.
