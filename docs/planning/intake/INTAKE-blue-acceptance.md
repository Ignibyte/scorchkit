---
title: INTAKE-blue-acceptance
status: promoted
created: 2026-12-21
ticket: TICKET-111
pipeline_spec: docs/planning/pipeline/completed/blue-acceptance.spec.md
---

# Rehearse the full workflow on both supported architectures

**B17** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Acceptance lead

Depends on [B04A](../tickets/closed/TICKET-098-blue-enforcement.md), [B16](../tickets/closed/TICKET-110-blue-kit.md).

## Problem or opportunity

Passing individual adapters does not establish that a new user can complete and resume a full review.

## Proposed outcome

Use a disposable UCSOS-shaped fixture with two deployments, independent inventory, source and runtime reports, approved metadata, formal test records and a changed release. Exercise ordinary prompts through a scoped host when available, then verify the exact underlying operations through the public CLI. Record credentials-free operation and approved live trials separately. Run full release gates and publish a local acceptance matrix.

Reuse or review [REVIEW-ACCEPTANCE.md](../../../docs/planning/REVIEW-ACCEPTANCE.md) · [test_codex.py](../../../integrations/defense/test_codex.py) · [conversation.py](../../../integrations/project/tests/conversation.py) · [foundation-rehearsal.md](../../../docs/guide/foundation-rehearsal.md) · [CONSTITUTION.md](../../../CONSTITUTION.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the synthetic project runs from bootstrap through recheck, ScorchKit shall produce the expected initial gaps, partial repair, verified correction and later reopening. | Compare per-step records, report and audit after a restart, an explicit stop, a repeated request and a competing writer. |
| REQ-002 | When the same scenario runs on native ARM64 and AMD64, ScorchKit shall show equivalent decisions with independent installation and execution receipts. | Compare normalized outcomes and preserve platform-specific measurements. Record any untested platform explicitly. |
| REQ-003 | When a reviewer or provider is unavailable, ScorchKit shall finish the independent local work with that reading still pending. | Exercise denied, disconnected, interrupted and malformed responses. Separately verify a real approved Blue session before claiming it. |
| REQ-004 | When a candidate is submitted for delivery, ScorchKit shall retain the current post-archive validation receipt and exact artifact identities. | Run both required delivery gates plus the separate worker and host suites. Confirm no unintended skips or private data in the report. |
| REQ-005 | When the same defensive review runs through different clients, ScorchKit shall reach equivalent decisions with matching authorized inputs. | Run the B04A manager and child scenarios on Codex, Claude Code, OMP and a client without hooks. Compare refusals, stored proof, pending work and cross-host resume. Leave any untested host unqualified. |

## Scope notes

Use no real UCSOS data or services. Require native architecture evidence for platform claims. Simulated clients, model-free MCP calls and actual live reviewer turns are distinct. Existing release gates remain mandatory.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B18](../tickets/closed/TICKET-112-blue-pilot.md).
