---
title: Bind control evidence to approved producers and trace distinct observations
pipeline_id: 2d4afb21-3dcc-47c9-8585-4c03f0ed9fc1
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-053
ticket_doc: docs/planning/tickets/closed/TICKET-053-evidence-provenance.md
aar: docs/planning/knowledge/aar/AAR-053-evidence-provenance.md
created: 2026-12-17
---

# Bind control evidence to approved producers and trace distinct observations — spec

## Intent

Pin control producers, show revoked evidence and distinguish source observations from reviewer opinions. A version label or repeated summary cannot identify the producer bytes or supply another independent check.

## Scope

- Implement foundation 1B, 1C and 1D in the existing passive reader, CLI, reports, guides and integration scenarios.
- Exclude fetching, opening producer paths, key enrollment, external product records and agent dispatch.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a producer policy is supplied, the control reader shall bind the approved producer, executable and rules digests to the plan and signed result. | Use a disposable signing identity and replace harmless same-version bytes, the issuer, plan and artifact. |
| REQ-002 | When an approved producer is revoked, the reader shall identify affected checks and withdraw current reliance without deleting history. | Compare signatures, coverage and snapshots before and after a host revocation. |
| REQ-003 | When specialists cite one source, the report shall show the single observation and separate opinions and formal control evidence. | Exercise the same artifact through two distinct assignments in JSON and HTML. |
| REQ-004 | When a producer policy is absent, existing records shall keep their plan, signature and Stop identities. | Replay the previous signed and stopped fixtures and direct the operator to the linked design references. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use bounded digest identities and preserve previously pinned v1 records. | The host authenticates the producer measurements and the signer separately. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-053-evidence-provenance.md`
- AAR: `docs/planning/knowledge/aar/AAR-053-evidence-provenance.md`
- Extend src/controls.rs, controls/evidence.rs and a focused provenance module. Reuse notes and the existing canonical digest and signature routines. Keep display accounting outside the sealed snapshot. Bind any revocations to the snapshot.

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
