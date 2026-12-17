---
title: Explain saved review replay and remaining case coverage
pipeline_id: 94fc8cde-61f7-42f0-994d-47188b08c352
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-052
ticket_doc: docs/planning/tickets/closed/TICKET-052-replay-coverage.md
aar: docs/planning/knowledge/aar/AAR-052-replay-coverage.md
created: 2026-12-17
---

# Explain saved review replay and remaining case coverage — spec

## Intent

Give operators separate replay, source inventory and case follow-up counts on saved reviews. Agreement with a saved decision can coexist with unanswered questions.

## Scope

- In scope are existing JSON and terminal projections, documentation and CLI regression checks for foundation 1A.
- Exclude new effects, new input fields, tool dispatch, changes to trust or the pinned evidence chain.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an export passes validation, the reader shall reconcile declared, received and admitted source records against distinct evidence digests. | Compare a complete fixture, shared digest and empty input. |
| REQ-002 | When the reader replays decisions, the report shall distinguish per-case current check evidence and remaining work from independent proof. | Exercise the supplied pass, failed and superseded checks and a pending context request through the CLI. |
| REQ-003 | When a prior head is supplied, the reader shall preserve deterministic reports for a match and reject any mismatch. | Reopen the existing fixture by its pinned digest and reject a missing item. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Preserve canonical identity, exact input validation and check semantics. | Counts describe supplied claims. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-052-replay-coverage.md`
- AAR: `docs/planning/knowledge/aar/AAR-052-replay-coverage.md`
- Use src/imported.rs and its projection adapter for the derived summary. Render in src/cli/imported.rs without changing the exploration ledger or the control review snapshot.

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
