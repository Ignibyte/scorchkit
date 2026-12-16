---
title: Deliver the managed local investigation review workflow
pipeline_id: 63e303b1-9762-4f58-9373-35ac7ebe6268
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-037
ticket_doc: docs/planning/tickets/closed/TICKET-037-managed-review.md
aar: docs/planning/knowledge/aar/AAR-037-managed-review.md
created: 2026-12-15
---

# Deliver the managed local investigation review workflow — spec

## Intent

Deliver a resumable defensive investigation from a bound source or evidence snapshot to a reviewable local timeline. Ship the five dependent workflow increments together so one fixture demonstrates the complete contract.

## Scope

- In: purpose and permission checks, durable team history, transitions, managed tools, guidance and read-only local viewing.
- Out: external target access, arbitrary subprocesses, automatic tool installation, real customer data and remote hosting.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a run starts, ScorchKit shall bind its objective, success criterion, purpose and limits to an authenticated project, engagement and exact retained input. | Use two projects and different content revisions. |
| REQ-002 | When work is requested, ScorchKit shall enforce the current engagement and the narrower run authority before acting. | Deny runtime work despite a broader grant and repeat after restart and grant revocation. |
| REQ-003 | When a user requests a change of purpose, ScorchKit shall keep the original limits and require a distinct authorized run for the follow-up. | Read both linked runs. |
| REQ-004 | When an authorized actor commits a change, ScorchKit shall preserve the named revision, parent, actor, time, action, result and source attribution. | Open latest and earlier versions after restart. |
| REQ-005 | When writers race or retry, ScorchKit shall admit one distinct change per parent and return a previously committed identical edit once. | Race two clients, interrupt a writer, retry after another edit. |
| REQ-006 | When a record is read, ScorchKit shall verify its canonical history, reference ownership, digest and retention before disclosing it. | Corrupt a revision, replace or expire evidence and try a foreign binding. |
| REQ-007 | When a request skips a step, lacks proof or uses stale state, ScorchKit shall reject it without advancing work. | Exercise the public transition table including denial history. |
| REQ-008 | When work is inconclusive, ScorchKit shall preserve the gap and allow a reasoned detour or explicit unmet or interrupted outcome. | Contrast empty successful inventories, failed work and unresolved claims. |
| REQ-009 | When a closed question is reopened, ScorchKit shall require a reason and a new attributable citation. | Compare fresh and reused citations. |
| REQ-010 | When a managed client connects, ScorchKit shall expose review operations with module guidance, available evidence formats, installation status and eligible actions. | Inspect the dedicated MCP session and verify a known binary is never invoked during discovery. |
| REQ-011 | When an agent requests a permitted source inventory or imports an artifact, ScorchKit shall distinguish observed results from supplied material and commentary. | Complete a local review via MCP with no shell, alternate dispatcher or raw store tool. |
| REQ-012 | When the operator opens a committed revision, ScorchKit shall produce a matching JSON record, written summary and escaped read-only timeline. | Compare event order, evidence and outcome, exercise hostile text, narrow and high contrast views, close and reopen locally. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | One service owns state changes and rechecks grants. | Interface discovery never authorizes work. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-037-managed-review.md`
- AAR: `docs/planning/knowledge/aar/AAR-037-managed-review.md`
- Architecture: docs/architecture/exploration-ledger.md and docs/architecture/team-service.md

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
