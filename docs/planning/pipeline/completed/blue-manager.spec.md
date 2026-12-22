---
title: Run a manager-led review from the project folder
pipeline_id: e3de6da5-c90c-418c-be21-ee215dc4224b
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-099
ticket_doc: docs/planning/tickets/closed/TICKET-099-blue-manager.md
aar: docs/planning/knowledge/aar/AAR-099-blue-manager.md
created: 2026-12-22
---

# Run a manager-led review from the project folder — spec

## Intent

Ship project-local Codex instructions, a manager skill and scoped MCP configuration. Combine project status, capability discovery, one inventory action and a cited next decision. Prefer a verified Daybreak Blue session. Show separately which host, program and reviewer were actually available. Provide the same deterministic brief in a local client with no account. Include a small synthetic prompt in onboarding.

## Scope

No account configuration or implicit data sharing. Bind approved reviewers to exact session and model. No automatic fallback, hidden retry, prompt forwarding or promotion of an opinion to evidence.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a trusted project opens in a new native client, ScorchKit shall display the correct release, open questions and observed operations. | In a fresh home discover and call the scoped tools without OMP or a model turn. Repeat in a second project. |
| REQ-002 | When the operator requests an inventory review, ScorchKit shall return a brief with citations, action taken, reason for stopping and next owner. | Use the two-component fixture. Compare the brief to the actual operation receipts and CLI output. |
| REQ-003 | When a provider is unconfigured, unavailable or declines, ScorchKit shall preserve the distinct status and the offline result. | Simulate all three conditions. Check no credential read, alternate provider call or claimed opinion. |
| REQ-004 | When a live Daybreak reading is requested, ScorchKit shall attribute it only on confirmed access and an observed response. | Use a separately approved fictional turn when access exists. Mark live acceptance pending otherwise. Do not infer access from GitHub connectivity. |
| REQ-005 | When the manager requests a review action, ScorchKit shall apply B04A even if the prompt or host requests a skipped step. | Repeat with a trusted adapter, a disabled adapter and direct MCP. Confirm the same decision and current prerequisites. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Derive the same manager brief in Rust for CLI and assignment MCP from the active plan, accepted release and admitted worker outcomes. | A client must be able to resume without a model. Preserve original citations and distinguish available actions from observed operations. |
| 2 | Keep the existing project skill path and supply an exclusive, opt-in local Codex registration for one verified assignment. | Preserve the original upgrade layout, operator edits and isolation between project folders. Leave account and trust choices with the operator. |
| 3 | Treat provider availability as a separate restricted status and hold live Daybreak Blue attribution. | No live response or access is authorized. A host name, workspace connection or caller label cannot supply an opinion or a grant. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-099-blue-manager.md`
- AAR: `docs/planning/knowledge/aar/AAR-099-blue-manager.md`
- [Model analysis](../../../architecture/model-analysis.md), [B04A evidence](../completed/blue-enforcement.notes.md) and [native client](../../../../integrations/defense/test_codex.py).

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
