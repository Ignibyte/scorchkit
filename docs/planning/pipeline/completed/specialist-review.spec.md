---
title: Coordinate specialist reviews of saved control evidence
pipeline_id: 388f46b8-a375-4b4f-b34c-f520999e1e63
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-049
ticket_doc: docs/planning/tickets/closed/TICKET-049-specialist-review.md
aar: docs/planning/knowledge/aar/AAR-049-specialist-review.md
created: 2026-12-17
---

# Coordinate specialist reviews of saved control evidence — spec

## Intent

Make the host-managed specialist round repeatable through review-controls, six role skills and a replayable closing review.

## Scope

- In scope are explicit, digest-bound assignments, advisory replies, an independent closing role, private reports, operator guidance and offline acceptance tests.
- Outside this ticket are engine model dispatch, new permissions, automatic hook retries, live testing, publication and edits to product repositories.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a manager supplies a panel, ScorchKit shall assign each applicable control to its dedicated skill on the pinned evidence. | Reverse brief order and compare the assignment IDs, skills and evidence. |
| REQ-002 | When the host returns opinions, ScorchKit shall reject stale or duplicate assignments and reused reviewer identities. | Replay changed inputs, unknown references, duplicate replies and reused authors through the CLI. |
| REQ-003 | When the final specialist replies, ScorchKit shall offer a closing assignment bound to the normalized responses. | Try premature closure and replay closure against a changed opinion. |
| REQ-004 | When a panel is active, ScorchKit shall keep open work visible on stop and preserve formal control outcomes. | Compare JSON, HTML and stopped reviews with the original signed and unsigned cases. |
| REQ-005 | When a host follows the manager skill, each reviewer shall return a role-specific advisory response on saved records only. | Exercise the skills with isolated evidence and verify a bounded round and replay. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep assignments in the offline coordinator and reasoning in the host. | A reply cannot grant execution or verify evidence. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-049-specialist-review.md`
- AAR: `docs/planning/knowledge/aar/AAR-049-specialist-review.md`
- Architecture in docs/architecture/agent.md and docs/guide/control-reviews.md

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
