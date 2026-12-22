---
title: Align project and agent instructions with observed component responsibilities
pipeline_id: 9fec6c04-45d3-457f-a274-fbbcccc1e90f
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-118
ticket_doc: docs/planning/tickets/closed/TICKET-118-component-agent-guide.md
aar: docs/planning/knowledge/aar/AAR-118-component-agent-guide.md
created: 2026-12-22
---

# Align project and agent instructions with observed component responsibilities — spec

## Intent

Instructions in installed projects need to describe the difference between a local tool, an approved action and a completed measurement. Update managed project guidance, role instructions, review skills and operator documentation consistently. Keep private authority on the operator side.

## Scope

- No automatic installation of host registrations, hooks, models or credentials.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an agent opens an installed project, ScorchKit shall direct it to the current brief and authorized operations, explain the launcher and service responsibilities and prohibit inference from tool installation. | Inspect generated guidance for each supported host and compare it with live doctor fields. |
| REQ-002 | When a role receives an assignment, ScorchKit shall point to the existing evidence, reply, refusal and stopping rules for that scope. | Check role guidance against fictional assigned and denied operations. |
| REQ-003 | When a project is upgraded, ScorchKit shall deliver the new managed guidance without overwriting operator-owned preferences or custom reports. | Compare managed file digests and operator files in a disposable upgrade. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Update managed guidance in place and preserve the five digest-bound saved-opinion prompts. | A documentation fix should not invalidate prior panel identities or change the managed file set. |
| 2 | Separate manager and specialist discovery, evidence, refusal and stopping rules. | A registered client, image or saved opinion cannot grant an action or replace a completed receipt. |
| 3 | Ship the same guide to each supported host and leave custom files untouched. | Keep model preferences, local reports and host configuration under operator control. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-118-component-agent-guide.md`
- AAR: `docs/planning/knowledge/aar/AAR-118-component-agent-guide.md`
- See `docs/architecture/project-runtime.md` and the design section in the companion notes.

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
