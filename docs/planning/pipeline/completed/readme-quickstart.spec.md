---
title: Introduce ScorchKit with a runnable offline review
pipeline_id: 54dfa499-8976-474f-9676-0fed5d2d9e51
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-060
ticket_doc: docs/planning/tickets/closed/TICKET-060-readme-quickstart.md
aar: docs/planning/knowledge/aar/AAR-060-readme-quickstart.md
created: 2026-12-17
---

# Introduce ScorchKit with a runnable offline review — spec

## Intent

Make the front page explain the agent workflow with a reproducible example that needs no live target or provider.

## Scope

- In scope are README.md, the changelog and ticket records.
- Runtime behavior, skill definitions, policy and host configuration stay unchanged.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader tries the README example, the default CLI shall show the initial handoff for four synthetic assignments. | Run the documented command and compare the handoff with the guide. |
| REQ-002 | When a reader follows a round, the README shall identify the owner, inputs and result of each step through closing, restart and retest. | Trace a partial response and compare the closing and repair steps with the recorded rehearsal. |
| REQ-003 | When a reader chooses a role, the README shall distinguish the six panel roles from the other host and plugin skills. | Check skill names and duties against the files and published catalogs. |
| REQ-004 | When a reader needs more detail, the README shall link to the relevant guides without losing the tested registry counts. | Resolve local links and run the public documentation census. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the shipped panel fixture. | A reader can reproduce the assignment state without a host. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-060-readme-quickstart.md`
- AAR: `docs/planning/knowledge/aar/AAR-060-readme-quickstart.md`
- See `docs/architecture/review-evidence.md` and `docs/architecture/host-readiness.md`.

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
