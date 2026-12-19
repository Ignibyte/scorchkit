---
title: Share approved offline status and compare saved interpretations
pipeline_id: d53e300f-2961-43f0-a86a-4f50649dfcfe
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-070
ticket_doc: docs/planning/tickets/closed/TICKET-070-review-status.md
aar: docs/planning/knowledge/aar/AAR-070-review-status.md
created: 2026-12-19
---

# Share approved offline status and compare saved interpretations — spec

## Intent

Produce one read-only, operator-approved status summary of a saved control review. Compare two attributed interpretations and reconcile cumulative usage independently of the saved decision.

## Scope

- Include the offline CLI, typed projection, two synthetic examples, operator guidance, reader outcomes, cumulative token and charge records.
- Exclude model integration, target activity, tmux effects, user identities, credential handling, embedded prices, execution and authorization decisions.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator previews a missing, empty or nonempty record, the CLI shall distinguish unknown from zero and show only derived counts, labels and states. | Exercise missing input, both fictional examples, held data and the private text boundary through the CLI. |
| REQ-002 | When a sharing decision does not match the supplied version, the CLI shall withhold the whole view. | Change observations, evidence, aliases and current status independently. Check for empty stdout on invalid input. |
| REQ-003 | When two interpretations differ, the summary shall identify each mismatched claim and keep stale opinions with their own snapshot. | Exercise the two reader roles, incorrect agreement, recorded refusal reasons and a late answer. Compare the original report after replay. |
| REQ-004 | When cumulative usage is present, the summary shall distinguish separate periods, repeated samples, decreases and missing charges. | Test separate sources and sessions, duplicate observations, malformed subsets, zero charges, resets and the seven-attempt totals. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Recompute the formal report through the existing reader. Bind each interpretation to that review and each sharing decision to the entire view. | Case counts, the host lifecycle and proof have different sources. A conversation cannot change an accepted decision. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-070-review-status.md`
- AAR: `docs/planning/knowledge/aar/AAR-070-review-status.md`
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
