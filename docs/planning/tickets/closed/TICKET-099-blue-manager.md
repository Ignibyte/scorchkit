---
title: TICKET-099-blue-manager
status: done
ticket_number: 099
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-manager.md
pipeline_spec: docs/planning/pipeline/completed/blue-manager.spec.md
---

# Run a manager-led review from the project folder

## Summary

Ship project-local Codex instructions, a manager skill and scoped MCP configuration. Combine project status, capability discovery, one inventory action and a cited next decision. Prefer a verified Daybreak Blue session. Show separately which host, program and reviewer were actually available. Provide the same deterministic brief in a local client with no account. Include a small synthetic prompt in onboarding.

## Why

A new operator wants to open the project and ask what changed. The manager needs a current project summary, proof of tool access and an honest report of what it could not do.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a trusted project opens in a new native client, ScorchKit shall display the correct release, open questions and observed operations. | In a fresh home discover and call the scoped tools without OMP or a model turn. Repeat in a second project. |
| REQ-002 | When the operator requests an inventory review, ScorchKit shall return a brief with citations, action taken, reason for stopping and next owner. | Use the two-component fixture. Compare the brief to the actual operation receipts and CLI output. |
| REQ-003 | When a provider is unconfigured, unavailable or declines, ScorchKit shall preserve the distinct status and the offline result. | Simulate all three conditions. Check no credential read, alternate provider call or claimed opinion. |
| REQ-004 | When a live Daybreak reading is requested, ScorchKit shall attribute it only on confirmed access and an observed response. | Use a separately approved fictional turn when access exists. Mark live acceptance pending otherwise. Do not infer access from GitHub connectivity. |
| REQ-005 | When the manager requests a review action, ScorchKit shall apply B04A even if the prompt or host requests a skipped step. | Repeat with a trusted adapter, a disabled adapter and direct MCP. Confirm the same decision and current prerequisites. |

## Scope

No account configuration or implicit data sharing. Bind approved reviewers to exact session and model. No automatic fallback, hidden retry, prompt forwarding or promotion of an opinion to evidence.

## Locked decisions

- Derive the same manager brief in Rust for CLI and assignment MCP from the active plan, accepted release and admitted worker outcomes.
- Keep the existing project skill path and supply an exclusive, opt-in local Codex registration for one verified assignment.
- Treat provider availability as a separate restricted status and hold live Daybreak Blue attribution.

## Recon

Read the completed B04A inspection and host evidence, project template, local Codex example, native client driver, review manager instructions and model-analysis contract. The existing review skill and launcher already have the project binding. Reuse those routes and verify discovery with two empty homes. A connection alone does not establish tool access.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-manager.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Verified separate project-local Codex clients, matched a persisted count to its receipt and preserved three missing control requirements. See [inspection and validation](../../pipeline/completed/blue-manager.notes.md).
