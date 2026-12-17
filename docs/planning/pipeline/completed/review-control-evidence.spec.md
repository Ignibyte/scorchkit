---
title: Evaluate saved control tests against the declared policy
pipeline_id: a9d803cb-8a49-48b1-aacf-b201e63a3a76
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-043
ticket_doc: docs/planning/tickets/closed/TICKET-043-review-control-evidence.md
aar: docs/planning/knowledge/aar/AAR-043-review-control-evidence.md
created: 2026-12-16
---

# Evaluate saved control tests against the declared policy — spec

## Intent

Compare saved, structured test results to the exact policy criteria. Show reported pass, failure, conflicting evidence and missing evidence separately. Preserve the issuer and trust status.

A passing test summary may hide a skipped case or cover a different revision.

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an authorization report includes only permitted cases, ScorchKit shall flag the absent denied-case evidence. | Compare incomplete and complete synthetic TENANT records. |
| REQ-002 | When a session test records a failed sign-out expectation, ScorchKit shall retain that failure despite a passing suite summary. | Replay a contradictory SESSION report. |
| REQ-003 | When a report belongs to another build, ScorchKit shall exclude it from the current decision. | Change only the BUILD digest. |
| REQ-004 | When a test is skipped or the issuer is unverified, ScorchKit shall preserve the verification gap. | Replay an unsigned record and a skipped AUDIT test. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Require independently supplied public keys for verified results. A suite summary can never override a failed case. | A self-declared issuer or passing summary can conceal incomplete evidence. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-043-review-control-evidence.md`
- AAR: `docs/planning/knowledge/aar/AAR-043-review-control-evidence.md`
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
