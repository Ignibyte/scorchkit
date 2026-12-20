---
title: TICKET-078-windows-test-names
status: done
ticket_number: 078
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/windows-test-names.spec.md
---

# Preserve the exact Cargo test target names on Windows

## Summary

Pass every selected workspace integration target to Cargo with its original name on Windows and Unix. Retain native tests and report remaining runtime failures from all test executables.

## Why

On the latest hosted run Windows compiled all targets but could not start the first integration executable because the JSON utility included a carriage return.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the target list includes CRLF or LF, the integration and coverage commands shall receive the same complete ordered target names. | Run both public command variants with an isolated argument capture and actual workspace target metadata. Check empty input and the coverage floor. |
| REQ-002 | When a test fails, the integration command shall return a failure and allow Cargo to report failures across the remaining executables. | Exercise a failing command in the argument capture and run the normal suite. Retain the native Windows job. |
| REQ-003 | When the release status is reported, compile and runtime results shall remain distinct and refer to the same hosted revision. | Check the exact local receipt, push and inspect native jobs separately. |

## Scope

- Include Normalize the final Windows line terminator in the public integration script for normal and coverage runs. Collect failure results across test executables without changing the failure status.
- Exclude Dropping any test, changing coverage thresholds, granting workflow access to private dependencies, new product behavior, scanning or public release.

## Locked decisions

- Consume the optional trailing carriage return at the shell argument boundary. Retain explicit test selection and the locked all-feature workspace. Windows programs can emit CRLF when Bash strips only LF. A test name must never include the line ending. Each failing executable should be visible in the same job.

## Recon

- Cross-compilation can reveal inactive imports but native execution still needs the runner.
- Verify runner-specific assumptions at the command boundary.
- Retain native CI coverage of platform-specific behavior.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/windows-test-names.spec.md`

## Log

- 2026-12-19: opened.
