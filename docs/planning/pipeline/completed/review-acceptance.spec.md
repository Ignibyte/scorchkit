---
title: Verify the combined defensive review on both fictional snapshots
pipeline_id: ffadf811-9ddf-41cf-b2ee-c7cf977ff4ba
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-072
ticket_doc: docs/planning/tickets/closed/TICKET-072-review-acceptance.md
aar: docs/planning/knowledge/aar/AAR-072-review-acceptance.md
created: 2026-12-19
---

# Verify the combined defensive review on both fictional snapshots — spec

## Intent

Verify both fictional reviews with two independent text readings, reproduce the recorded conclusions through the CLI and shared view, and publish the acceptance evidence for the defensive workflow.

## Scope

- Include the two approved aggregate summaries, observed responses to the same facts, independent offline comparison, public end-to-end scenarios, usage accounting and documented release limits.
- Exclude private records or transcripts in Git, account configuration changes, automatic model orchestration, tool use by a reader, product checks or a release decision for Lotline.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When both readers answer the fictional examples, the evidence shall compare each response to the independent saved report and identify the scope of the observation. | Record the same-input comparison, each requested client, observed result and identity limits. |
| REQ-002 | When the viewer is detached, missing, stale, unapproved or interrupted, the original decision and approved interpretation history shall reproduce. | Exercise the public tmux check and CLI suite, mapping each acceptance case to a named result. |
| REQ-003 | When usage is estimated or partially reported, the evidence shall separate it from billing and keep unavailable information explicit. | Reconcile token counts, repeated samples, reset behavior, cached input and charges with each source. |
| REQ-004 | When acceptance is recorded, the roadmap shall distinguish software qualification from real product verification. | Check the README links and all acceptance rows. Verify a final delivery receipt after archive. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Compare the same aggregate example separately in the two existing clients. Retain only the typed claims and measurement limits. | Only an observed client response to this snapshot can count as its reading. The original saved report determines the result. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-072-review-acceptance.md`
- AAR: `docs/planning/knowledge/aar/AAR-072-review-acceptance.md`
- Architecture: docs/architecture/review-evidence.md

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
