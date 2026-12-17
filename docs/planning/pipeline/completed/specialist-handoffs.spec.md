---
title: Reconcile incomplete rounds and preserve specialist reassignment history
pipeline_id: ec8f5313-6d60-49dc-97e0-62f7ddaae45e
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-054
ticket_doc: docs/planning/tickets/closed/TICKET-054-specialist-handoffs.md
aar: docs/planning/knowledge/aar/AAR-054-specialist-handoffs.md
created: 2026-12-17
---

# Reconcile incomplete rounds and preserve specialist reassignment history — spec

## Intent

Reconcile source records, current assignments and evidence at every private handoff. Keep reassignment history attributable. A partial return, missing source page and failed check require different follow-up. A stale reply must never satisfy the replacement role.

## Scope

- Implement 2A–2C with optional interruption and reassignment inputs, derived progress and private reports in the existing review-controls path.
- Exclude dispatch, expanded scope, altered issuer decisions, operator authentication and real product data.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | While specialists are outstanding, the handoff shall identify missing, interrupted, failed or budget-limited roles separately from returned opinions and verified controls. | Interrupt two of four returns, replay a stopped round and reject a premature close. Compare JSON and HTML. |
| REQ-002 | When the host reassigns a reviewed role, the reader shall preserve the old opinion, source, reason and replacement while counting only current opinions. | Reassign a disputed session review and reject stale IDs, recycled authors and a changed explanation. |
| REQ-003 | When a review accompanies a panel, the reader shall reject missing pages and distinguish the complete source count from unfinished work. | Truncate the checked export. With the full export and three responses, verify both formats and stable assignment IDs. |
| REQ-004 | When no new fields are supplied, the reader shall preserve the existing assignment and snapshot identities. | Replay existing panel and Stop fixtures. Exercise the public CLI after a fresh process start. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep the role roster and signed proof unchanged. Only the host can choose a replacement. | The CLI validates saved data and cannot spawn or authorize a reviewer. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-054-specialist-handoffs.md`
- AAR: `docs/planning/knowledge/aar/AAR-054-specialist-handoffs.md`
- Extend src/controls/panel.rs and notes.rs, the source citation index, coordinator and src/cli/controls/html.rs. Keep empty extensions outside legacy identities. Link progress and historical opinions by digest.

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
