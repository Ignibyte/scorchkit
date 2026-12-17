---
title: Bind dated independent retests to each part of a declared repair
pipeline_id: 61bb98b4-52ab-40e5-b8f1-bcbc465da7cd
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-055
ticket_doc: docs/planning/tickets/closed/TICKET-055-repair-scope.md
aar: docs/planning/knowledge/aar/AAR-055-repair-scope.md
created: 2026-12-17
---

# Bind dated independent retests to each part of a declared repair — spec

## Intent

Record a dated repair scope and independently signed part-by-part retests without losing the original saved report or policy exclusions. One check can verify a limited property. It cannot establish every part of a larger change. A later failure on the same revision must remain visible.

## Scope

- Implement 3A–3B on authorized synthetic saved records, private reports, documentation and integration scenarios.
- Exclude automatic repair, live scanning, real credentials, real CI attestations, data deletion and advisory decisions.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a repair names multiple parts, the reader shall show separate outcomes and keep the case open until every part has independent evidence. | Exercise one of two parts, an author-only receipt, a full confirmation and a subsequent failure. |
| REQ-002 | When a dated retest is supplied, the reader shall bind it to the immutable original report, pinned plan, change, revision, scope and specific part. | Reproduce the original JSON bytes and exclusions. Reject a changed original digest, incomplete scope, signature reuse, foreign revision and out-of-order time. |
| REQ-003 | When the packet contains only earlier v1 decisions, the reader shall preserve prior signatures and behavior. | Replay the existing worked fixture and Stop cases through the same CLI. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the existing canonical signature, role separation, adverse result and history rules for each part. | Require a pinned plan and retain the initial saved JSON digest without changing the original file. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-055-repair-scope.md`
- AAR: `docs/planning/knowledge/aar/AAR-055-repair-scope.md`
- Extend src/controls/remediation.rs with a focused repair module and reuse src/imported.rs for initial JSON identity. Render details in src/cli/controls/html.rs. Keep policy and source binding in core. Retain the existing plan, Event and Stop contracts.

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
