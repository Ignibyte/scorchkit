---
title: TICKET-093-defense-local
status: done
ticket_number: 093
type: feature
created: 2026-12-21
closed: 2026-12-21
intake:
pipeline_spec: docs/planning/pipeline/completed/defense-local.spec.md
---

# Run offline inventory checks and cited reviews independently of OMP

## Summary

Add a separate offline defense command for local inventory quality, cited summaries and report checks. A local MCP client can request the same results for one operator-selected input without OMP.

## Why

The installed 1.2 inventory kit has no ScorchKit MCP connection. The operator wants a standalone local review independent of the chat host.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator selects a supported regular file, the checker shall return its project-compatible count, fingerprint and citation. | Public CLI trials in four formats and comparison with the lab record. |
| REQ-002 | When inventory metadata is incomplete, the review shall identify missing fields or unresolved coverage without claiming release approval. | Positive, empty and incomplete fixtures. |
| REQ-003 | When an operator verifies a saved report, the app shall reject a different input or modified report. | Replay and changed-report tests. |
| REQ-004 | When a host requests local MCP interaction, ScorchKit shall offer only bounded review operations on the input fixed at startup. | Stdio discovery, successful requests, unknown operations and disallowed arguments. |
| REQ-005 | When the checker runs, Docker shall isolate a single-purpose nonroot process with no network, host mounts or runtime downloads. | Inspect the running container and exercise the CLI with OMP absent. |
| REQ-006 | When an operator requests a local installation, setup shall preserve existing projects, commands and evidence. | Collision, fresh install and post-install history comparison. |

## Scope

- In scope are four local inventory formats, metadata checks, reproducible report verification, stdio MCP, local installation and fixture-based acceptance.
- Out of scope are target operations, vulnerability discovery, general command execution, provider calls, OMP changes, public distribution and any change to existing project services.

## Locked decisions

- Keep OMP and all provider accounts outside the offline workflow. Install alongside the current projects after testing.

## Recon

- Use the existing inventory parser and citation scheme. The project kit uses a separate Rust service. General MCP and the managed inventory session are separate interfaces.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/defense-local.spec.md`

## Log

- 2026-12-21 opened. Local installation and ARM64 acceptance passed. The public kit and existing projects remain unchanged.
