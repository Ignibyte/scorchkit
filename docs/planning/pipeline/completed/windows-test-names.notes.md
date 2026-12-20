---
title: Preserve the exact Cargo test target names on Windows — notes
pipeline_id: b8e3d0c0-b14b-4dc7-a9f5-1da784292d6e
---

# Preserve the exact Cargo test target names on Windows — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Cross-compilation can reveal inactive imports but native execution still needs the runner. Verify runner-specific assumptions at the command boundary. Retain native CI coverage of platform-specific behavior.
- The user requested the delivery plan including verification of the complete Windows job. This step addresses the new failure in run 50569442310 after successful native compilation.

## Phase 2 — Design

- Keep test selection in the single shared Bash script. Normalize the final CR left after the Bash read. Pass the normal suite a Cargo reporting option without changing coverage or failure handling. No new effects or dependency.
- Files include bin/integration.sh and docs/guide/development.md, changelog and planning records.
- Verify both sets of arguments from the workspace inventory with LF and CRLF via isolated command capture. Reject an empty set and propagate a deliberate failing exit. Run just check and both complete gates before verifying the pushed head and native jobs.

## Phase 3 — Implement

- Both normal and coverage invocations consume one optional terminal carriage return after reading each target name. The normal test invocation asks Cargo to report every failing executable. Added the behavior and failure semantics to the development guide.
- No change to feature selection, test inventory, lockfile, workflow permissions, coverage floor or test result handling. Used an isolated public-interface run with two real Cargo targets in addition to the argument capture.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The quoted Bash expression consumes one trailing carriage return for each argument. | Info | Both invocation modes use the same argument array. Confirmed with LF and CRLF. |
| 2 | Data integrity | Continuing after a failed executable must retain a failing status. | Info | The real two-target Cargo exercise observed the last target and exit 101 when the first target failed. |
| 3 | Security | An unquoted argument could undergo expansion. | Info | Retain separate quoted array entries. No new flags come from metadata. |
| 4 | Simplicity | The minimum change is located at the shell read boundary. | Info | Keep the common loop and document the normal suite behavior. |

## Phase 4 — Validate

- Captured the arguments to bash bin/integration.sh in both normal and coverage modes with LF and CRLF output from jq, using all test names from cargo metadata --locked --no-deps --format-version 1. Ran the public script on a disposable two-executable Cargo workspace with real compilations and a deliberate failing first target.
- Before the change, the Windows line ending remained on every argument. Afterward all 38 unique names matched the original inventory in each of four combinations. Empty selection failed. Both executables ran, with success normally and Cargo exit 101 for the deliberate failure.
- ShellCheck and the normal 14 development checks passed. Rerun the full delivery gate before and after archival.
- The seven delivery-only checks run separately. Native Windows behavior and the hosted private console prerequisite require the actual GitHub job results on the push.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.14% line coverage. The transition checked the receipt.
- Updated the integration and coverage instructions in the development guide. Submitted AAR-078.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Windows passed Clippy but Cargo reported the first selected target as absent. The same carriage return affected coverage argument selection. | A native Windows JSON utility may emit both characters even when a Bash reader consumes only the line feed. | Compare the exact target arguments against the workspace inventory under LF and CRLF and verify a failing child still fails the command. | PR-scorchkit-windows-test-names-001 |
