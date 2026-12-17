---
title: Require independent evidence for remediation decisions
pipeline_id: 77300656-566f-436d-bd19-8d011fe178d8
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-046
ticket_doc: docs/planning/tickets/closed/TICKET-046-review-fix-independence.md
aar: docs/planning/knowledge/aar/AAR-046-review-fix-independence.md
created: 2026-12-16
---

# Require independent evidence for remediation decisions — spec

## Intent

Add a separate verification decision for an existing case, changed revision and independently authenticated result. Keep the original provider status and all earlier decisions intact. Require a documented source of trust before accepting independent confirmation.

A consistent receipt can still lack independent confirmation. The saved finding reader already checks receipt structure.

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the change author also supplies the only approval, ScorchKit shall show that independent confirmation is missing. | Use matching reviewer and change-author identities. |
| REQ-002 | When a signed result refers to the wrong revision, ScorchKit shall reject it for that case. | Compare valid and mismatched synthetic attestations. |
| REQ-003 | When a later authenticated result contradicts a pass, ScorchKit shall reopen the decision while retaining both references. | Read back the full history after a failing follow-up. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Verify signed attestations against the exact saved case, plan and parent. Keep independent decisions separate from the provider and the change author. | A mathematically consistent check can describe a different revision or a self-review. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-046-review-fix-independence.md`
- AAR: `docs/planning/knowledge/aar/AAR-046-review-fix-independence.md`
- Architecture references include [control reviews](../../../guide/control-reviews.md) and [coverage](../../../architecture/exploration-ledger.md).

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
