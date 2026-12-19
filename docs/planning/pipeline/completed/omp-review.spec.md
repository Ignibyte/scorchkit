---
title: Deliver the eight OMP milestones for offline review and rehearse in tmux
pipeline_id: 89b3930b-bcbc-40cc-9493-4c4aa28f8dd8
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-062
ticket_doc: docs/planning/tickets/closed/TICKET-062-omp-review.md
aar: docs/planning/knowledge/aar/AAR-062-omp-review.md
created: 2026-12-19
---

# Deliver the eight OMP milestones for offline review and rehearse in tmux — spec

## Intent

Make OMP the interactive host for saved-evidence panels. Demonstrate the eight approved milestones in one integrated release using real OMP and synthetic inputs.

## Scope

- In scope are release pinning, native extension, contracts, Rust replay, six roles, provider simulation, operator UX, evaluation, packaging and tmux.
- Out of scope are real account usage, private data transfer, new scanner behavior and changing prior ticket work.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When starting OMP, the host shall verify the qualified release. | Clean install and drift checks |
| REQ-002 | When receiving a decision, the extension shall enforce strict structure and role identity. | Malformed and mismatched responses |
| REQ-003 | When resuming a round, the host shall replay saved replies against the pinned Rust inputs. | Restart and stale state scenarios |
| REQ-004 | When coordinating a panel, OMP shall separate manager, applicable specialists and closer. | Six-session tmux rehearsal |
| REQ-005 | When qualifying provider compatibility, the rehearsal shall use synthetic requests without real credentials. | Metered local simulation and errors |
| REQ-006 | When inspecting a round, the operator shall see progress, usage, failures and formal coverage separately. | OMP dashboard and commands |
| REQ-007 | When evaluating a rehearsal, tests shall compare the review and independent Rust results. | Public integration corpus and existing verification fixtures |
| REQ-008 | When installing the release, an operator shall have repeatable setup and rollback instructions. | Fresh isolated install and gate |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | OMP for interaction, Rust for validated records | Preserve evidence and replay |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-062-omp-review.md`
- AAR: `docs/planning/knowledge/aar/AAR-062-omp-review.md`
- Architecture: docs/architecture/host-readiness.md and planned OMP guide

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
