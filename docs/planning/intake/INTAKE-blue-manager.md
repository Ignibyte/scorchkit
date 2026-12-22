---
title: INTAKE-blue-manager
status: promoted
created: 2026-12-21
ticket: TICKET-099
pipeline_spec: docs/planning/pipeline/completed/blue-manager.spec.md
---

# Run a manager-led review from the project folder

**B05** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Blue manager host maintainer

Depends on [B02](../tickets/closed/TICKET-095-blue-capabilities.md), [B03](../tickets/closed/TICKET-096-blue-worker.md), [B04](../tickets/closed/TICKET-097-blue-ledger.md), [B04A](../tickets/closed/TICKET-098-blue-enforcement.md).

## Problem or opportunity

A new operator wants to open the project and ask what changed. The manager needs a current project summary, proof of tool access and an honest report of what it could not do.

## Proposed outcome

Ship project-local Codex instructions, a manager skill and scoped MCP configuration. Combine project status, capability discovery, one inventory action and a cited next decision. Prefer a verified Daybreak Blue session. Show separately which host, program and reviewer were actually available. Provide the same deterministic brief in a local client with no account. Include a small synthetic prompt in onboarding.

Reuse or review [example.py](../../../integrations/defense/example.py) · [test_codex.py](../../../integrations/defense/test_codex.py) · [SKILL.md](../../../.agents/skills/scorchkit-manage-review/SKILL.md) · [model-analysis.md](../../../docs/architecture/model-analysis.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a trusted project opens in a new native client, ScorchKit shall display the correct release, open questions and observed operations. | In a fresh home discover and call the scoped tools without OMP or a model turn. Repeat in a second project. |
| REQ-002 | When the operator requests an inventory review, ScorchKit shall return a brief with citations, action taken, reason for stopping and next owner. | Use the two-component fixture. Compare the brief to the actual operation receipts and CLI output. |
| REQ-003 | When a provider is unconfigured, unavailable or declines, ScorchKit shall preserve the distinct status and the offline result. | Simulate all three conditions. Check no credential read, alternate provider call or claimed opinion. |
| REQ-004 | When a live Daybreak reading is requested, ScorchKit shall attribute it only on confirmed access and an observed response. | Use a separately approved fictional turn when access exists. Mark live acceptance pending otherwise. Do not infer access from GitHub connectivity. |
| REQ-005 | When the manager requests a review action, ScorchKit shall apply B04A even if the prompt or host requests a skipped step. | Repeat with a trusted adapter, a disabled adapter and direct MCP. Confirm the same decision and current prerequisites. |

## Scope notes

No account configuration or implicit data sharing. Bind approved reviewers to exact session and model. No automatic fallback, hidden retry, prompt forwarding or promotion of an opinion to evidence.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B06](../tickets/closed/TICKET-100-blue-build.md).
