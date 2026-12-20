---
title: Restore the native CI checks required for the saved review application
pipeline_id: 4efb0b5d-4a2a-425c-ae96-e0627d8c3e3b
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-074
ticket_doc: docs/planning/tickets/closed/TICKET-074-review-ci.md
aar: docs/planning/knowledge/aar/AAR-074-review-ci.md
created: 2026-12-19
---

# Restore the native CI checks required for the saved review application — spec

## Intent

Restore the CI prerequisites for qualifying the Mac saved-review application without changing product behavior.

## Scope

- Include Use a separate compiler for one dependency checker, pin PostgreSQL client and service major versions together and preserve working platform checks when compiling on Windows.
- Exclude Changes to product permissions, target effects, coverage thresholds, builds from release tags or workflow permissions.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When CI installs the dependency checker, the tool shall build with a compatible pinned compiler and leave the product on Rust 1.96.0. | Install the exact tool and run the dependency command. Compare product compiler versions. |
| REQ-002 | When test and coverage exercise the restore case, the three PostgreSQL client programs shall use major version 16. | Check the configured executable path and versions and run the real upgrade rehearsal against a disposable PostgreSQL 16 instance. |
| REQ-003 | When Windows compiles platform-specific helpers, the build shall omit unused Unix-only checks and retain native Clippy with all warnings denied. | Inspect target-specific call sites, run local gates, and observe native jobs on push. |
| REQ-004 | When the user receives a proposed package, the delivery record shall distinguish local checks from observed hosted results. | Track the exact commit on GitHub before release qualification. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the existing jobs with explicit tool selection and platform-specific compilation. | The mismatched client and inactive platform branches should be corrected where they enter the build. A green hosted run is required before release. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-074-review-ci.md`
- AAR: `docs/planning/knowledge/aar/AAR-074-review-ci.md`
- Architecture: docs/architecture/team-service.md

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
