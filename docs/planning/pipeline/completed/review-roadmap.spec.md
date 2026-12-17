---
title: Finalize the review roadmap and assess external tools
pipeline_id: ab3cbbcd-3147-4925-b780-f1249c61df2d
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-050
ticket_doc: docs/planning/tickets/closed/TICKET-050-review-roadmap.md
aar: docs/planning/knowledge/aar/AAR-050-review-roadmap.md
created: 2026-12-17
---

# Finalize the review roadmap and assess external tools — spec

## Intent

Reconcile the shipped review beta, specify the next evidence milestones and publish a source-linked decision for every requested external reference.

## Scope

- In scope are operator documentation, the roadmap, research notes, decision criteria and bounded checks of suitable standalone utilities on synthetic data.
- Exclude changes to the engine, production deployment, provider writes, offensive testing and importing third-party implementation code or prompts.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator reads the roadmap, the document shall distinguish delivered workflows, prioritized follow-up and the evidence required to advance. | Compare the roadmap, ticket ledger and published operations. |
| REQ-002 | When readers compare the requested references, the research shall describe the kind of artifact, workflow fit, evidence and limitation of each source. | Reconcile the source checklist with citations and research notes. |
| REQ-003 | When a candidate overlaps an existing capability, the assessment shall explain whether to use a standalone tool, rebuild a principle, defer or decline. | Review the decision matrix and evaluation criteria against current architecture. |
| REQ-004 | When a tool is exercised, the notes shall distinguish the observed result from published claims. | Check recorded version, fixture, outcome and limits or document the reason for deferral. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Evaluate standalone programs at a process boundary and derive original designs from public behavior. | Preserve ScorchKit ownership of decisions, evidence and scope. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-050-review-roadmap.md`
- AAR: `docs/planning/knowledge/aar/AAR-050-review-roadmap.md`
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
