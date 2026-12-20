---
aar: AAR-078-windows-test-names
ticket: TICKET-078
pipeline: windows-test-names
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-078 — Preserve the exact Cargo test target names on Windows

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-runner-tools-001 | Ticket 076 | Cross-compilation can reveal inactive imports but native execution still needs the runner. |
| PR-scorchkit-review-ci-001 | Ticket 074 | Verify runner-specific assumptions at the command boundary. |
| PR-scorchkit-target-inactive-mutation-files-001 | Ticket 023 | Retain native CI coverage of platform-specific behavior. |

## What happened

Corrected LF and CRLF input handling in the shared normal and coverage test selector. The normal suite runs all selected executables and returns a failure when any executable fails.

## Novel findings

Shell argument capture showed the invisible final carriage return. The target existed in the native Cargo inventory and had already compiled during Clippy.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Windows passed Clippy but Cargo reported the first selected target as absent. The same carriage return affected coverage argument selection. | GitHub Actions run 50569442310 and the local CRLF reproduction |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-windows-test-names-001 | Compare the exact target arguments against the workspace inventory under LF and CRLF and verify a failing child still fails the command. | A native Windows JSON utility may emit both characters even when a Bash reader consumes only the line feed. |

## Effectiveness

The script selected all 38 integration target names for normal and coverage runs. A real two-executable fixture continued after a failure and returned a nonzero status. The hosted native run remains separate evidence.
