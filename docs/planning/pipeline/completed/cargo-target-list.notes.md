---
title: Select Cargo integration executables without native text line endings — notes
pipeline_id: ae796dc5-64ad-4b63-b976-2f4c9d9d2e7d
---

# Select Cargo integration executables without native text line endings — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Argument capture must cover both normal and coverage commands. A hosted run still failed after isolated single-CR checks passed. Runner behavior must be observed on the actual platform. Keep native execution separate from cross-platform compilation.
- The user asked to finish the delivery plan, including native tests. The first target name failed in the hosted Windows job for 9f9a491.

## Phase 2 — Design

- Keep metadata selection in jq in bin/integration.sh. Emit the names and explicit separators as raw joined output. Bash reads a tab at a time with no word splitting or evaluation. Reject invalid names and an empty inventory. Preserve failure propagation and all suite flags.
- Files include bin/integration.sh and docs/guide/development.md, changelog and planning records.
- Exercise the public script with actual metadata and a controlled output converter plus argument recorder. Check earlier failure and malformed inputs. Run just check, both full gates and the native hosted Windows job on push.

## Phase 3 — Implement

- Changed the shared selector and developer guide. Joined raw output ends every name with a tab. Empty, malformed and incomplete lists stop before Cargo. Preserved test and coverage flags and the existing CI jobs.
- Reproduced the failure with a second carriage return. The actual number of Windows translations is unknown. Avoided all line terminators rather than assuming a count.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Joined output removes native line breaks. The shared quoted array and command flags preserve normal and coverage semantics. | Info | Checked the actual arguments under three output conversions. Native execution still needs the hosted job. |
| 2 | Data integrity | Checking only the final tab could accept a truncated list ending after a complete name. | Medium | Added a distinct record separator after the final target. Both commands rejected truncation on either side of the first delimiter. |
| 3 | Security | The selector checks names and never interprets them as a shell command. Permissions and thresholds are unchanged. | Info | Confirmed malformed and empty metadata fail before execution. |
| 4 | Simplicity | Both commands still use a single selector. Extra line-conversion tools would add platform dependencies. | Info | Retained jq and Bash only with a comment on the terminator. |

## Phase 4 — Validate

- Ran bash bin/integration.sh in normal and coverage modes against the 38 unique test targets from cargo metadata --locked --no-deps --format-version 1. Interposed a local recorder and applied zero, one or two carriage returns to each LF on jq output. Checked empty input, malformed names, truncation before and after the first tab and child failure.
- The old script reproduced the extra carriage return on the third conversion. The new script delivered all 38 exact names in all six combinations. Both modes rejected every malformed or truncated case. Normal integration retained exit 47 from the failing recorder.
- ShellCheck, git diff --check and just check passed. The 14 fast checks ran successfully. Run the full delivery gate with a disposable PostgreSQL 16 service and verify the matching receipt at phase transition.
- Fast mode reserves seven checks for delivery. Native Windows execution still requires the pushed revision. This repair does not grant public CI access to private dependencies.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.13% line coverage. The transition checked the receipt.
- Updated the development guide to explain the common selection protocol. Submitted AAR-079.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Windows compiled all targets but still rejected the first integration executable name. | This preserves explicit arguments across shells and fails when the selection stops after a complete name but before the end of the list. | Avoid native line endings as data delimiters and require a distinct end marker before executing an integration target list. | PR-scorchkit-cargo-target-list-001 |
