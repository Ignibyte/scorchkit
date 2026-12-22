---
title: TICKET-102-blue-provenance
status: done
ticket_number: 102
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-provenance.md
pipeline_spec: docs/planning/pipeline/completed/blue-provenance.spec.md
---

# Verify supplied release records and license declarations

## Summary

Use a reviewed SHA-256 measurement and an independently pinned issuer for signed records. Exercise the installed sqv for OpenPGP metadata, and evaluate offline Cosign bundle verification only for an actual matching format. Preserve ScorchKit's existing signing schemes. Use declared SPDX license fields and evaluate REUSE on a bounded local fixture for declaration coverage. Keep separate verdicts for byte identity, issuer, release binding and license metadata.

## Why

A matching digest proves reproducibility only. BUILD needs independent producer information and a distinct way to track license declarations.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When approved signed metadata is supplied, ScorchKit shall report the verified issuer and precise subject. | Use a local fixture with a pinned public key, wrong issuer, altered bytes, expired policy and withdrawn producer. |
| REQ-002 | When the receipt describes a different release or unavailable trust profile, ScorchKit shall keep release binding unresolved. | Replay a valid signature on the preceding build and a supported file with no trusted issuer. |
| REQ-003 | When a declared license is missing or ambiguous, ScorchKit shall report a metadata gap separately from provenance. | Compare present, missing, mixed and NOASSERTION declarations without issuing a legal conclusion. |
| REQ-004 | When a utility cannot meet offline or platform requirements, ScorchKit shall keep that adapter unavailable and state the supported alternatives. | Demonstrate offline verification or record an explicit exclusion and show the resulting open coverage on both architecture reports. |

## Scope

Public verification material only. Keep trust roots independent of the submission. Do not sign, publish or certify legal compliance. Do not use an unrelated signature format as a replacement.

## Locked decisions

- Verify a release statement with the existing public Ed25519 verification path and a plan-selected key, producer and validity period.
- Keep package declaration counts independent from the release claim. Use the embedded SPDX ID snapshot for single declared IDs only.
- Exercise installed sqv against saved distribution metadata separately from project authorization. Keep unavailable adapters explicit on both platforms.

## Recon

Read the B06 and B07 case logs, offline issuer, control producer policy and withdrawal rule, project distribution verification, SPDX enum and recorded tool inventory. The local worker lists sqv 1.5.0-1 and lacks REUSE and Cosign. Use the existing B06 synthetic issuer harness only for isolated test records. Preserve the verified distribution key and use no real signing material.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-provenance.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Exercised release evidence and license coverage independently through ARM64 CLI and MCP. See [inspection and validation](../../pipeline/completed/blue-provenance.notes.md).
