---
title: INTAKE-mcp-sdk-review
status: candidate
created: 2026-12-05
ticket:
pipeline_spec:
---

# Restore saved-evidence compatibility with the locked MCP SDK

> This proposal predates the [OMP panel](../../guide/omp.md). The current
> integration supports synthetic review only. Proposed features below
> describe separate engine or host work.

## Problem

The locked rmcp 3.12.1 SDK changed the types for prompt roles, prompt and tool replies,
and list metadata. The root adapter fails to compile. This blocks three release checks
for TICKET-036, including checks for code outside MCP.

## Acceptance

| ID | Required behavior | Verification |
|---|---|---|
| SDK-1 | When a client requests remediation, scan comparison, or an executive summary, the SDK shall serialize both message roles, the project text, and the description. | Exercise all three builders in the MCP package and inspect the wire JSON. |
| SDK-2 | When a reviewer compares two saved scans, the prompt shall distinguish a missing observation from a verified fix. | Assert that the comparison requests evidence for resolution. |
| SDK-3 | When an agent connects over a supported transport, the advertised operations shall match what the server can dispatch for that session. | Exercise discovery, direct requests, denied operations, and the repository DIFF gate. |

## Delivery order

TICKET-036 covers the saved-evidence prompts, assessment intake, finding review, and prompt list response during validation.
The owner selected the agent host as the primary operator. The user should be able to
request defensive work through a host and have it call ScorchKit, inspect the returned
evidence, and report the result. The CLI remains available for direct operation. Keep
authorization and evidence checks in ScorchKit for requests from either entry point.

Verify a defensive workflow from the agent connection through its result. Exercising the
SDK's data types alone cannot establish that the transport works. The remaining tool-result adapter serves the full command inventory, including source review and pentesting. Verify the intended
capabilities at dispatch and preserve the agent-driven design when planning that migration.

### Legacy client compatibility

The owner approved retiring direct-launch calls from local stdio and authenticated HTTP, including existing clients. Discovery and dispatch now use the same explicit published list. The replacement success case verifies a supplied saved run and ledger and returns recorded progress. The denial case calls retired tools directly with and without a fabricated run ID and counts requests at the loopback target. Server-held permissions for new work belong to the managed-session ticket.

Track the scheduler dependency in [timestamp compatibility](INTAKE-timestamp-compatibility.md).
