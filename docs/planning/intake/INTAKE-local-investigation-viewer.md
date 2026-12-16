---
title: INTAKE-local-investigation-viewer
status: candidate
created: 2026-12-05
ticket:
pipeline_spec:
---

# Reopen an investigation timeline in a local on-demand viewer

## Dependency and purpose

Managed investigation session and durable history. Reuse the local console and report writers to let a human follow or revisit a run where ScorchKit executes.

## Acceptance

| ID | Requirement | Verification |
|---|---|---|
| REQ-001 | When a person opens a run, ScorchKit shall render its goal, permissions, chronology, evidence and outcome from a specified committed revision. | Compare event order, references, denials and outcome across the JSON record, written report and browser using one fixture. |
| REQ-002 | When the viewer renders untrusted material, ScorchKit shall preserve redaction, escape output, and enforce read access for the requested run. | Use a synthetic secret, an HTML marker, an unresolved citation and a second project. Verify display and access behavior. |
| REQ-003 | When the viewer exits, ScorchKit shall release its loopback listener and preserve the local run according to its retention policy. | Stop the process, verify the listener is gone and reopen the same revision in a new process. No remote hosting is required. |

[Delivery order](../ROADMAP.md#remaining-investigation-tickets) · [Shared workflow contract](INTAKE-investigation-workflow.md)
