---
title: INTAKE-managed-investigation-session
status: candidate
created: 2026-12-05
ticket:
pipeline_spec:
---

# Drive a managed defensive investigation through the agent interface

> This proposal predates the [OMP panel](../../guide/omp.md). The current
> integration supports synthetic review only. Proposed features below
> describe separate engine or host work.

## Dependency and purpose

Enforced investigation transitions and a buildable MCP adapter. The host coordinates the operator session. The managed session must mediate investigation actions even when the agent knows the name of another installed tool.

For a managed source review, MCP presents the known analyzers, current state and allowed actions. The bot selects a source check for the bound revision. The VM host enforces the permitted analyzer, read-only source mount and network restrictions when starting it. ScorchKit records the decision and accepts the result against that run and step. A tool listed in inventory, including an executable installed in the VM, can be unavailable for the current run. The bot must be able to explain that distinction to the operator.

## Acceptance

| ID | Requirement | Verification |
|---|---|---|
| REQ-001 | When the bot requests work, ScorchKit shall offer supported evidence formats and eligible defensive actions for the current run. | From an actual client, request a source review of a generated local fixture, collect its result and cite it in the evaluation without a human CLI handoff. |
| REQ-002 | When the bot supplies a result, ScorchKit shall record whether ScorchKit observed the work or received an external artifact. | Import an existing result. Verify the history records the import and does not claim the bot executed the named tool. |
| REQ-003 | When the managed session attempts to bypass a required transition, ScorchKit shall reject the action at the service or host boundary before it causes an effect. | Try direct requests over each enabled transport and attempts to access an independent shell or writable record store. Confirm denial and unchanged state. Repeat with a lost reply and verify a single accepted action. |

[Delivery order](../ROADMAP.md#remaining-investigation-tickets) · [Shared workflow contract](INTAKE-investigation-workflow.md)
