---
title: Preserve the exact Cargo test target names on Windows
pipeline_id: b8e3d0c0-b14b-4dc7-a9f5-1da784292d6e
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-078
ticket_doc: docs/planning/tickets/closed/TICKET-078-windows-test-names.md
aar: docs/planning/knowledge/aar/AAR-078-windows-test-names.md
created: 2026-12-19
---

# Preserve the exact Cargo test target names on Windows — spec

## Intent

Pass every selected workspace integration target to Cargo with its original name on Windows and Unix. Retain native tests and report remaining runtime failures from all test executables.

## Scope

- Include Normalize the final Windows line terminator in the public integration script for normal and coverage runs. Collect failure results across test executables without changing the failure status.
- Exclude Dropping any test, changing coverage thresholds, granting workflow access to private dependencies, new product behavior, scanning or public release.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the target list includes CRLF or LF, the integration and coverage commands shall receive the same complete ordered target names. | Run both public command variants with an isolated argument capture and actual workspace target metadata. Check empty input and the coverage floor. |
| REQ-002 | When a test fails, the integration command shall return a failure and allow Cargo to report failures across the remaining executables. | Exercise a failing command in the argument capture and run the normal suite. Retain the native Windows job. |
| REQ-003 | When the release status is reported, compile and runtime results shall remain distinct and refer to the same hosted revision. | Check the exact local receipt, push and inspect native jobs separately. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Consume the optional trailing carriage return at the shell argument boundary. Retain explicit test selection and the locked all-feature workspace. | Windows programs can emit CRLF when Bash strips only LF. A test name must never include the line ending. Each failing executable should be visible in the same job. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-078-windows-test-names.md`
- AAR: `docs/planning/knowledge/aar/AAR-078-windows-test-names.md`
- Architecture: docs/architecture/workspace.md

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
