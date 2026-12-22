---
title: TICKET-111-blue-acceptance
status: done
ticket_number: 111
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-acceptance.md
pipeline_spec: docs/planning/pipeline/completed/blue-acceptance.spec.md
---

# Rehearse the full workflow on both supported architectures

## Summary

Use a disposable UCSOS-shaped fixture with two deployments, independent inventory, source and runtime reports, approved metadata, formal test records and a changed release. Exercise ordinary prompts through a scoped host when available, then verify the exact underlying operations through the public CLI. Record credentials-free operation and approved live trials separately. Run full release gates and publish a local acceptance matrix.

## Why

Passing individual adapters does not establish that a new user can complete and resume a full review.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the synthetic project runs from bootstrap through recheck, ScorchKit shall produce the expected initial gaps, partial repair, verified correction and later reopening. | Compare per-step records, report and audit after a restart, an explicit stop, a repeated request and a competing writer. |
| REQ-002 | When the same scenario runs on native ARM64 and AMD64, ScorchKit shall show equivalent decisions with independent installation and execution receipts. | Compare normalized outcomes and preserve platform-specific measurements. Record any untested platform explicitly. |
| REQ-003 | When a reviewer or provider is unavailable, ScorchKit shall finish the independent local work with that reading still pending. | Exercise denied, disconnected, interrupted and malformed responses. Separately verify a real approved Blue session before claiming it. |
| REQ-004 | When a candidate is submitted for delivery, ScorchKit shall retain the current post-archive validation receipt and exact artifact identities. | Run both required delivery gates plus the separate worker and host suites. Confirm no unintended skips or private data in the report. |
| REQ-005 | When the same defensive review runs through different clients, ScorchKit shall reach equivalent decisions with matching authorized inputs. | Run the B04A manager and child scenarios on Codex, Claude Code, OMP and a client without hooks. Compare refusals, stored proof, pending work and cross-host resume. Leave any untested host unqualified. |

## Scope

Use no real UCSOS data or services. Require native architecture evidence for platform claims. Simulated clients, model-free MCP calls and actual live reviewer turns are distinct. Existing release gates remain mandatory.

## Locked decisions

- Use one disposable two-deployment project from the pinned 1.3.16 archive for the release lifecycle. Compare immutable proof and gaps across a pause, competing requests, restart, repair and contradiction.
- Separate the no-hook stdio matrix, actual client connections, native tool calls and synthetic conversations from any live reviewer claim.
- Retain the exact tested archive hash, image pins, normalized results and gate receipts locally. Mark missing native AMD64, provider, product and distribution proof as held.

## Recon

Read the prior acceptance record, host readiness, independent evidence rules, B04A and B16 rehearsals. Direct service and client observations have distinct meanings. A managed proof must remain absent from unbound history. Preserve the final candidate and use only fictional data and isolated profiles.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-acceptance.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Rehearsed one fictional application from setup through a reopened change, with separate platform, native client and live reviewer statuses. See [inspection and validation](../../pipeline/completed/blue-acceptance.notes.md).
