---
title: Preserve unresolved reviews at host shutdown and document defensive replay
pipeline_id: 880a79b0-8520-4539-b4ae-be1ee9e4053a
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-065
ticket_doc: docs/planning/tickets/closed/TICKET-065-review-check.md
aar: docs/planning/knowledge/aar/AAR-065-review-check.md
created: 2026-12-19
---

# Preserve unresolved reviews at host shutdown and document defensive replay — spec

## Intent

Give analysts one local check for saved evidence, skill inventory and host shutdown. Preserve an explicit denial and partial progress across callbacks and replay.

## Scope

- Include local CLI integration tests, a review check recipe, README and defensive end-to-end test plan.
- Exclude live providers, external dispatch, target registration, scans, credential handling and hook installation.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a host ends a partial synthetic review, the report shall retain the outstanding reason, completed opinions, original counts and unchanged formal coverage. | Exercise the CLI with a child stop, parent stop or interruption and repeated replay. |
| REQ-002 | When an operator checks local review support on Unix, a single recipe shall exercise the skill inventory, saved findings and lifecycle checks without invoking a provider. | Run the recipe and verify the named cases in its output. |
| REQ-003 | When an analyst follows the README, the linked plan shall distinguish local results from live access and product verification. | Check the links and compare the results with the public CLI. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the existing passive callback and immutable review contracts. | Shutdown records status only. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-065-review-check.md`
- AAR: `docs/planning/knowledge/aar/AAR-065-review-check.md`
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
