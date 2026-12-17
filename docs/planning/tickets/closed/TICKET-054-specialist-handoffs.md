---
title: TICKET-054-specialist-handoffs
status: done
ticket_number: 054
type: feature
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/specialist-handoffs.spec.md
---

# Reconcile incomplete rounds and preserve specialist reassignment history

## Summary

Reconcile source records, current assignments and evidence at every private handoff. Keep reassignment history attributable.

## Why

A partial return, missing source page and failed check require different follow-up. A stale reply must never satisfy the replacement role.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | While specialists are outstanding, the handoff shall identify missing, interrupted, failed or budget-limited roles separately from returned opinions and verified controls. | Interrupt two of four returns, replay a stopped round and reject a premature close. Compare JSON and HTML. |
| REQ-002 | When the host reassigns a reviewed role, the reader shall preserve the old opinion, source, reason and replacement while counting only current opinions. | Reassign a disputed session review and reject stale IDs, recycled authors and a changed explanation. |
| REQ-003 | When a review accompanies a panel, the reader shall reject missing pages and distinguish the complete source count from unfinished work. | Truncate the checked export. With the full export and three responses, verify both formats and stable assignment IDs. |
| REQ-004 | When no new fields are supplied, the reader shall preserve the existing assignment and snapshot identities. | Replay existing panel and Stop fixtures. Exercise the public CLI after a fresh process start. |

## Scope

- Implement 2A–2C with optional interruption and reassignment inputs, derived progress and private reports in the existing review-controls path.
- Exclude dispatch, expanded scope, altered issuer decisions, operator authentication and real product data.

## Locked decisions

- Keep the role roster and signed proof unchanged. Only the host can choose a replacement.

## Recon

- No active bulletins. The prior roster uses a frozen base and a bounded opinion ledger. The projection already rejects any partial source page. Use its validated case count and preserve sibling assignment IDs.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/specialist-handoffs.spec.md`

## Log

- 2026-12-17: opened.
