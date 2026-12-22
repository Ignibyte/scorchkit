---
title: Rehearse the full workflow on both supported architectures
pipeline_id: 5c5ca229-7058-46ed-9017-5bd7c57feeca
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-111
ticket_doc: docs/planning/tickets/closed/TICKET-111-blue-acceptance.md
aar: docs/planning/knowledge/aar/AAR-111-blue-acceptance.md
created: 2026-12-22
---

# Rehearse the full workflow on both supported architectures — spec

## Intent

Use a disposable UCSOS-shaped fixture with two deployments, independent inventory, source and runtime reports, approved metadata, formal test records and a changed release. Exercise ordinary prompts through a scoped host when available, then verify the exact underlying operations through the public CLI. Record credentials-free operation and approved live trials separately. Run full release gates and publish a local acceptance matrix.

## Scope

Use no real UCSOS data or services. Require native architecture evidence for platform claims. Simulated clients, model-free MCP calls and actual live reviewer turns are distinct. Existing release gates remain mandatory.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the synthetic project runs from bootstrap through recheck, ScorchKit shall produce the expected initial gaps, partial repair, verified correction and later reopening. | Compare per-step records, report and audit after a restart, an explicit stop, a repeated request and a competing writer. |
| REQ-002 | When the same scenario runs on native ARM64 and AMD64, ScorchKit shall show equivalent decisions with independent installation and execution receipts. | Compare normalized outcomes and preserve platform-specific measurements. Record any untested platform explicitly. |
| REQ-003 | When a reviewer or provider is unavailable, ScorchKit shall finish the independent local work with that reading still pending. | Exercise denied, disconnected, interrupted and malformed responses. Separately verify a real approved Blue session before claiming it. |
| REQ-004 | When a candidate is submitted for delivery, ScorchKit shall retain the current post-archive validation receipt and exact artifact identities. | Run both required delivery gates plus the separate worker and host suites. Confirm no unintended skips or private data in the report. |
| REQ-005 | When the same defensive review runs through different clients, ScorchKit shall reach equivalent decisions with matching authorized inputs. | Run the B04A manager and child scenarios on Codex, Claude Code, OMP and a client without hooks. Compare refusals, stored proof, pending work and cross-host resume. Leave any untested host unqualified. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use one disposable two-deployment project from the pinned 1.3.16 archive for the release lifecycle. Compare immutable proof and gaps across a pause, competing requests, restart, repair and contradiction. | A collection of independent passing tests does not prove that the same project resumes with coherent decisions. Reuse the existing public fixture builders. |
| 2 | Separate the no-hook stdio matrix, actual client connections, native tool calls and synthetic conversations from any live reviewer claim. | The same service owns assignments and history. A connection alone cannot establish an opinion, hook or delegated action. Do not send provider traffic. |
| 3 | Retain the exact tested archive hash, image pins, normalized results and gate receipts locally. Mark missing native AMD64, provider, product and distribution proof as held. | A verified ARM64 run cannot certify another platform or authorize rollout. Keep receipts outside their own worktree hash. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-111-blue-acceptance.md`
- AAR: `docs/planning/knowledge/aar/AAR-111-blue-acceptance.md`
- [Host readiness](../../../architecture/host-readiness.md), [review evidence](../../../architecture/review-evidence.md), [B04A](../completed/blue-enforcement.notes.md), [B16](../completed/blue-kit.notes.md) and [previous acceptance](../../REVIEW-ACCEPTANCE.md).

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
