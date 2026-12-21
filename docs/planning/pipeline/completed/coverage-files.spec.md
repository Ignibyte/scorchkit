---
title: Keep generated coverage files out of the checkout and document local outputs
pipeline_id: 69c56602-4e88-420d-8977-7b49ab2100e6
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-088
ticket_doc: docs/planning/tickets/closed/TICKET-088-coverage-files.md
aar: docs/planning/knowledge/aar/AAR-088-coverage-files.md
created: 2026-12-20
---

# Keep generated coverage files out of the checkout and document local outputs — spec

## Intent

Keep freshly generated default LLVM profiles out of the repository root after coverage and document what can be cleaned without losing saved work.

## Scope

- In scope are local generated artifacts, coverage housekeeping and operator documentation.
- Exclude changes to runtime capabilities, worker environments, evidence, gate thresholds and test selection.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When local coverage leaves a new default LLVM raw profile in the workspace root, the coverage command shall retain it under Cargo's target directory. | Run delivery coverage with an external target and compare the checkout before and after. |
| REQ-002 | When profiles already exist, the command shall leave those files, symlinks and unrelated paths untouched. | Compare a pre-existing sentinel and a link across a coverage run. |
| REQ-003 | When coverage exits unsuccessfully, the command shall report failure. | Exercise an unattainable coverage threshold without changing the baked floor. |
| REQ-004 | When an operator reviews the cleanup guide, it shall distinguish generated output from installation, rollback and evidence records. | Compare paths with the deployed review and verify the enrolled record after cleanup. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep the coverage invocation, targets and threshold intact. | Only the location of supplemental artifacts changes. |
| 2 | Preserve earlier files and leave runtime environment isolation unchanged. | A cleanup request grants no additional worker capabilities. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-088-coverage-files.md`
- AAR: `docs/planning/knowledge/aar/AAR-088-coverage-files.md`
- See the development guide and the signed reader recovery guide.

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
