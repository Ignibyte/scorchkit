---
title: Sequence the review foundation before Lotline
pipeline_id: e0de49c8-a377-4aab-96e3-3ea299c4c89c
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-051
ticket_doc: docs/planning/tickets/closed/TICKET-051-foundation-roadmap.md
aar: docs/planning/knowledge/aar/AAR-051-foundation-roadmap.md
created: 2026-12-17
---

# Sequence the review foundation before Lotline — spec

## Intent

Sequence the research decisions into a foundation backlog with observable exit checks before Lotline. The earlier order required product work before proving reusable review behavior. The operator explicitly wants the foundation built first.

## Scope

- In scope are planning, research navigation and readiness guidance.
- Exclude feature implementation, runtime changes, tool installation, approvals and product access.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the roadmap is opened, it shall place reusable work and a synthetic rehearsal before any new Lotline work. | Follow the sequence from the README and readiness page. |
| REQ-002 | When the research is mapped to milestones, the plan shall account for all 33 source decisions and the separate AgentShield trial. | Compare source names and decisions with the register. |
| REQ-003 | When a reader evaluates an external candidate, the plan shall explain what standalone, reference and deferred mean for that candidate. | Check both standalone decisions, the three reference applications and nine reopening conditions. |
| REQ-004 | When the foundation is assessed, each required work item shall have a responsible role and observable completion evidence. | Trace the positive and incomplete rehearsal cases through the checklist. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Prove reusable behavior on independent fixtures before a product trial. | Avoid making the trial its own prerequisite. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-051-foundation-roadmap.md`
- AAR: `docs/planning/knowledge/aar/AAR-051-foundation-roadmap.md`
- Architecture in docs/architecture/agent.md and docs/architecture/mcp.md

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
