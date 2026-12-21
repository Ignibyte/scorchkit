---
title: Run live inventory and build reviews from OMP
pipeline_id: e699bc61-fd62-45d0-a4a8-8bd012e4ef27
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-087
ticket_doc: docs/planning/tickets/closed/TICKET-087-omp-review-recovery.md
aar: docs/planning/knowledge/aar/AAR-087-omp-review-recovery.md
created: 2026-12-20
---

# Run live inventory and build reviews from OMP — spec

## Intent

Prove ordinary OMP review of a real local inventory through a Linux guest and independent review of build metadata. Keep the existing reader for history. Promote the new experience only after observed live proof.

## Scope

- In scope are passive inventory counts, release provenance, separate reviewer opinions, restart and installation verification.
- Exclude target operations, arbitrary model tools, new scanner access, permission changes to existing profiles, raw data disclosure and replacing the evidence store.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When OMP opens the review workspace, the host shall identify the current project, revision and manager without a briefing. | Start from two fresh terminals and compare against the selected project. |
| REQ-002 | When the configured provider is unavailable, the host shall report the interruption. | Observe the unavailable state and zero simulated replies in the live session. |
| REQ-003 | When the manager requests a lockfile count, ScorchKit shall return the observation bound to the selected input. | For each file, compare the cited count with an independent count of its package entries. |
| REQ-004 | When a specialist responds, the host shall attribute the interpretation to its session, reported model and source revision. | Compare the two live child records with the report, including a different reviewer model. |
| REQ-005 | When a partial review resumes, the host shall preserve completed work. | Interrupt one reviewer and compare the earlier citation and assignment history after restart. |
| REQ-006 | When an independent reading disagrees, ScorchKit shall retain the original evidence unchanged. | Compare the source digest before and after a disputed reading. |
| REQ-007 | When the operator switches back to the prior installation, saved projects shall remain readable. | Reopen an existing review and compare its revision and evidence digest. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use live OMP conversation with a narrow inventory summary. | The reader is a separate application. |
| 2 | Retain the managed review protocol and original observations in the guest. | Its transitions and citations are checked by ScorchKit. |
| 3 | Separate assignment, opinion, provider failure and source identity. | An exit code cannot establish an answer. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-087-omp-review-recovery.md`
- AAR: `docs/planning/knowledge/aar/AAR-087-omp-review-recovery.md`
- Architecture is described by docs/planning/intake/INTAKE-omp-review-recovery.md and docs/architecture/exploration-ledger.md.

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
