---
title: Reconcile the roadmap, delivery guidance and host access documentation
pipeline_id: 08ff319f-554d-4f3b-93e1-a4b659a79312
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-039
ticket_doc: docs/planning/tickets/closed/TICKET-039-documentation-refresh.md
aar: docs/planning/knowledge/aar/AAR-039-documentation-refresh.md
created: 2026-12-16
---

# Reconcile the roadmap, delivery guidance and host access documentation — spec

## Intent

Help operators distinguish the local inventory beta, host setup and uncommitted proposals before planning more work.

## Scope

- In scope are current documentation, navigation, historical labels and the ticket record.
- Outside scope are runtime changes, scans, access grants, target data, publishing and policy changes.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader opens the roadmap, it shall distinguish delivered work, candidate ideas and deployment checks. | Trace the status to the queue, closed tickets and intakes. |
| REQ-002 | When a contributor follows live delivery guidance, it shall direct them through the current pipeline and receipt checks. | Compare the guide and index against the constitution and exercise the documented transitions. |
| REQ-003 | When an operator checks host readiness, the guide shall distinguish Blue access, general MCP and managed review permissions. | Compare with official account guidance and current published contracts. |
| REQ-004 | When a reader follows a local link in the refreshed pages, it shall reach the intended file or heading. | Check paths and fragments before and after archive. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Preserve original intake and gate evidence. | Readers can verify what was true for each release. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-039-documentation-refresh.md`
- AAR: `docs/planning/knowledge/aar/AAR-039-documentation-refresh.md`
- Architecture guidance lives in `docs/architecture/exploration-ledger.md` and `docs/architecture/mcp.md`.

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
