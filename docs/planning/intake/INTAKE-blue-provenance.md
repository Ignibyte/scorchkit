---
title: INTAKE-blue-provenance
status: promoted
created: 2026-12-21
ticket: TICKET-102
pipeline_spec: docs/planning/pipeline/completed/blue-provenance.spec.md
---

# Verify supplied release records and license declarations

**B08** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Release evidence maintainer

Depends on [B03](../tickets/closed/TICKET-096-blue-worker.md), [B06](../tickets/closed/TICKET-100-blue-build.md), [B07](../tickets/closed/TICKET-101-blue-sbom.md).

## Problem or opportunity

A matching digest proves reproducibility only. BUILD needs independent producer information and a distinct way to track license declarations.

## Proposed outcome

Use a reviewed SHA-256 measurement and an independently pinned issuer for signed records. Exercise the installed sqv for OpenPGP metadata, and evaluate offline Cosign bundle verification only for an actual matching format. Preserve ScorchKit's existing signing schemes. Use declared SPDX license fields and evaluate REUSE on a bounded local fixture for declaration coverage. Keep separate verdicts for byte identity, issuer, release binding and license metadata.

Reuse or review [provenance.rs](../../../src/controls/provenance.rs) · [evidence.rs](../../../src/controls/evidence.rs) · [review-evidence.md](../../../docs/architecture/review-evidence.md) · [README.md](../../../integrations/project/distribution/README.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When approved signed metadata is supplied, ScorchKit shall report the verified issuer and precise subject. | Use a local fixture with a pinned public key, wrong issuer, altered bytes, expired policy and withdrawn producer. |
| REQ-002 | When the receipt describes a different release or unavailable trust profile, ScorchKit shall keep release binding unresolved. | Replay a valid signature on the preceding build and a supported file with no trusted issuer. |
| REQ-003 | When a declared license is missing or ambiguous, ScorchKit shall report a metadata gap separately from provenance. | Compare present, missing, mixed and NOASSERTION declarations without issuing a legal conclusion. |
| REQ-004 | When a utility cannot meet offline or platform requirements, ScorchKit shall keep that adapter unavailable and state the supported alternatives. | Demonstrate offline verification or record an explicit exclusion and show the resulting open coverage on both architecture reports. |

## Scope notes

Public verification material only. Keep trust roots independent of the submission. Do not sign, publish or certify legal compliance. Do not use an unrelated signature format as a replacement.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B09](../tickets/closed/TICKET-103-blue-reports.md).
