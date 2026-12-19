---
title: Observe trusted host callbacks on a synthetic review
pipeline_id: a00b9dcc-5ca7-4bd0-b423-4e9c8eb631db
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-067
ticket_doc: docs/planning/tickets/closed/TICKET-067-callback-trial.md
aar: docs/planning/knowledge/aar/AAR-067-callback-trial.md
created: 2026-12-19
---

# Observe trusted host callbacks on a synthetic review — spec

## Intent

Verify actual host delivery of Stop, SubagentStop and Interrupt on registered synthetic reviews.

## Scope

- Include a local compatibility trial with a synthetic panel, host-issued events, restart checks and a guide to interpreting discrepancies.
- Exclude changing hook trust, global configuration, private inputs, provider routing or target actions.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the host ends a turn, the trial shall compare host observations with the passive callback receipt. | Check the actual callback status, terminal flag, session state and two independent reads. |
| REQ-002 | When a child completes, the trial shall distinguish its own observation from parent termination. | Compare the parent registration before the child, after the child and at terminal replay. |
| REQ-003 | When an operator interrupts a disposable turn, the trial shall report whether the callback recorded interruption and retained the original gaps. | Check the stopped state against the saved fixture and distinguish any missing callback. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Register only fresh synthetic sessions in the trusted project. | An event can update a local lifecycle record but cannot submit another task or approve evidence. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-067-callback-trial.md`
- AAR: `docs/planning/knowledge/aar/AAR-067-callback-trial.md`
- Architecture: docs/architecture/host-readiness.md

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
