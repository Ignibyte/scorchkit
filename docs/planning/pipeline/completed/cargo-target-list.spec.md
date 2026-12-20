---
title: Select Cargo integration executables without native text line endings
pipeline_id: ae796dc5-64ad-4b63-b976-2f4c9d9d2e7d
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-079
ticket_doc: docs/planning/tickets/closed/TICKET-079-cargo-target-list.md
aar: docs/planning/knowledge/aar/AAR-079-cargo-target-list.md
created: 2026-12-19
---

# Select Cargo integration executables without native text line endings — spec

## Intent

Select the complete ordered Cargo test inventory without using newlines to pass test names between native tools and Bash.

## Scope

- Include Harden both integration and coverage selection, keep the full suite and existing CI, and update the developer guide.
- Exclude New application features, permissions, extra tooling, coverage exclusions, external targets and public release.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When jq serializes a valid inventory, the script shall select all unique integration names in order without native line endings. | Capture the public script arguments from actual Cargo metadata under LF, CRLF and repeated CR conversion for both modes. Inspect hosted Windows after push. |
| REQ-002 | When the test inventory is empty or contains a malformed name, the selector shall stop before executing tests or coverage. | Supply empty and malformed metadata and observe nonzero status with no test arguments emitted. |
| REQ-003 | When any selected executable fails, the integration command shall retain the test runner failure. | Verify command failure and full target selection. Preserve the coverage threshold, all features and the normal no-fail-fast flag. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use jq joined output with an explicit tab terminator on every target. Reject empty names or control characters before constructing arguments. | The earlier LF and CRLF tests succeeded locally but the same commit failed in the actual Windows job. Avoid native newline translation completely. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-079-cargo-target-list.md`
- AAR: `docs/planning/knowledge/aar/AAR-079-cargo-target-list.md`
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
