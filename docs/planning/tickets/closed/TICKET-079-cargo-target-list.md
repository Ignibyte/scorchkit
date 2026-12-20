---
title: TICKET-079-cargo-target-list
status: done
ticket_number: 079
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/cargo-target-list.spec.md
---

# Select Cargo integration executables without native text line endings

## Summary

Select the complete ordered Cargo test inventory without using newlines to pass test names between native tools and Bash.

## Why

GitHub run 50572785710 compiled Windows but Cargo still received a line ending with the first target after the single-carriage-return fix.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When jq serializes a valid inventory, the script shall select all unique integration names in order without native line endings. | Capture the public script arguments from actual Cargo metadata under LF, CRLF and repeated CR conversion for both modes. Inspect hosted Windows after push. |
| REQ-002 | When the test inventory is empty or contains a malformed name, the selector shall stop before executing tests or coverage. | Supply empty and malformed metadata and observe nonzero status with no test arguments emitted. |
| REQ-003 | When any selected executable fails, the integration command shall retain the test runner failure. | Verify command failure and full target selection. Preserve the coverage threshold, all features and the normal no-fail-fast flag. |

## Scope

- Include Harden both integration and coverage selection, keep the full suite and existing CI, and update the developer guide.
- Exclude New application features, permissions, extra tooling, coverage exclusions, external targets and public release.

## Locked decisions

- Use jq joined output with an explicit tab terminator on every target. Reject empty names or control characters before constructing arguments. The earlier LF and CRLF tests succeeded locally but the same commit failed in the actual Windows job. Avoid native newline translation completely.

## Recon

- Argument capture must cover both normal and coverage commands. A hosted run still failed after isolated single-CR checks passed.
- Runner behavior must be observed on the actual platform.
- Keep native execution separate from cross-platform compilation.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/cargo-target-list.spec.md`

## Log

- 2026-12-19: opened.
