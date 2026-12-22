---
title: Verify supplied release records and license declarations
pipeline_id: c794cbb9-75f0-4447-b9b6-98bf70b2ca01
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-102
ticket_doc: docs/planning/tickets/closed/TICKET-102-blue-provenance.md
aar: docs/planning/knowledge/aar/AAR-102-blue-provenance.md
created: 2026-12-22
---

# Verify supplied release records and license declarations — spec

## Intent

Use a reviewed SHA-256 measurement and an independently pinned issuer for signed records. Exercise the installed sqv for OpenPGP metadata, and evaluate offline Cosign bundle verification only for an actual matching format. Preserve ScorchKit's existing signing schemes. Use declared SPDX license fields and evaluate REUSE on a bounded local fixture for declaration coverage. Keep separate verdicts for byte identity, issuer, release binding and license metadata.

## Scope

Public verification material only. Keep trust roots independent of the submission. Do not sign, publish or certify legal compliance. Do not use an unrelated signature format as a replacement.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When approved signed metadata is supplied, ScorchKit shall report the verified issuer and precise subject. | Use a local fixture with a pinned public key, wrong issuer, altered bytes, expired policy and withdrawn producer. |
| REQ-002 | When the receipt describes a different release or unavailable trust profile, ScorchKit shall keep release binding unresolved. | Replay a valid signature on the preceding build and a supported file with no trusted issuer. |
| REQ-003 | When a declared license is missing or ambiguous, ScorchKit shall report a metadata gap separately from provenance. | Compare present, missing, mixed and NOASSERTION declarations without issuing a legal conclusion. |
| REQ-004 | When a utility cannot meet offline or platform requirements, ScorchKit shall keep that adapter unavailable and state the supported alternatives. | Demonstrate offline verification or record an explicit exclusion and show the resulting open coverage on both architecture reports. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Verify a release statement with the existing public Ed25519 verification path and a plan-selected key, producer and validity period. | A digest is byte identity only. A missing, withdrawn or expired trust policy cannot authorize a current release decision. Preserve the existing B06 and signed distribution formats. |
| 2 | Keep package declaration counts independent from the release claim. Use the embedded SPDX ID snapshot for single declared IDs only. | Missing, ambiguous and mixed declarations require separate reporting. No conclusion about legal obligations. |
| 3 | Exercise installed sqv against saved distribution metadata separately from project authorization. Keep unavailable adapters explicit on both platforms. | The worker distribution keyring cannot authenticate a project. Never change format to manufacture a positive result or retrieve inputs. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-102-blue-provenance.md`
- AAR: `docs/planning/knowledge/aar/AAR-102-blue-provenance.md`
- [Review evidence](../../../architecture/review-evidence.md), [B07 acceptance](../completed/blue-sbom.notes.md) and [producer policy](../../../../src/controls/provenance.rs).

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
