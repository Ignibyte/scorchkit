---
title: TICKET-074-review-ci
status: done
ticket_number: 074
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/review-ci.spec.md
---

# Restore the native CI checks required for the saved review application

## Summary

Restore the CI prerequisites for qualifying the Mac saved-review application without changing product behavior.

## Why

The operator accepted the delivery plan that identifies previously failing Windows, coverage, test, fast and dependency jobs at 324106f.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When CI installs the dependency checker, the tool shall build with a compatible pinned compiler and leave the product on Rust 1.96.0. | Install the exact tool and run the dependency command. Compare product compiler versions. |
| REQ-002 | When test and coverage exercise the restore case, the three PostgreSQL client programs shall use major version 16. | Check the configured executable path and versions and run the real upgrade rehearsal against a disposable PostgreSQL 16 instance. |
| REQ-003 | When Windows compiles platform-specific helpers, the build shall omit unused Unix-only checks and retain native Clippy with all warnings denied. | Inspect target-specific call sites, run local gates, and observe native jobs on push. |
| REQ-004 | When the user receives a proposed package, the delivery record shall distinguish local checks from observed hosted results. | Track the exact commit on GitHub before release qualification. |

## Scope

- Include Use a separate compiler for one dependency checker, pin PostgreSQL client and service major versions together and preserve working platform checks when compiling on Windows.
- Exclude Changes to product permissions, target effects, coverage thresholds, builds from release tags or workflow permissions.

## Locked decisions

- Use the existing jobs with explicit tool selection and platform-specific compilation. The mismatched client and inactive platform branches should be corrected where they enter the build. A green hosted run is required before release.

## Recon

- Keep platform-specific runtime verification on native runners.
- Select the toolchain for each build explicitly.
- Keep the intentional database failure and verify the committed marker.
- Run Cargo commands sequentially.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-ci.spec.md`

## Log

- 2026-12-19: opened.
