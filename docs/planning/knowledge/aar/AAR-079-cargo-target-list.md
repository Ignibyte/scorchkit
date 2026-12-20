---
aar: AAR-079-cargo-target-list
ticket: TICKET-079
pipeline: cargo-target-list
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-079 — Select Cargo integration executables without native text line endings

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-windows-test-names-001 | Ticket 078 | Argument capture must cover both normal and coverage commands. A hosted run still failed after isolated single-CR checks passed. |
| PR-scorchkit-runner-tools-001 | Ticket 076 | Runner behavior must be observed on the actual platform. |
| PR-scorchkit-review-ci-001 | Ticket 074 | Keep native execution separate from cross-platform compilation. |

## What happened

Removed native line endings from test selection and rejected target lists missing the final record separator. Both test commands keep their full argument lists and failure semantics.

## Novel findings

A local test with one carriage return passed before the hosted job failed. Repeating newline translation locally reproduced the failure. A final delimiter alone would accept a list truncated between complete names.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Windows compiled all targets but still rejected the first integration executable name. | GitHub Actions run 50572785710 on 9f9a491 and a local doubled line-ending reproduction |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-cargo-target-list-001 | Avoid native line endings as data delimiters and require a distinct end marker before executing an integration target list. | This preserves explicit arguments across shells and fails when the selection stops after a complete name but before the end of the list. |

## Effectiveness

All 38 target names matched the normal and coverage inventories with three different output conversions. Both modes rejected invalid, empty and truncated input. Native job results must be read on the exact push.
