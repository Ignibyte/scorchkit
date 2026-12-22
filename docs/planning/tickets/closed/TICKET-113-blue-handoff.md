---
title: TICKET-113-blue-handoff
status: done
ticket_number: 113
type: docs
created: 2026-12-22
closed: 2026-12-22
intake:
pipeline_spec: docs/planning/pipeline/completed/blue-handoff.spec.md
---

# Guide the first Blue Team project review from the README

## Summary

Give a new operator a verified entry point for a fictional Blue Team project, with a clear choice between the local candidate and the published installer.

## Why

The main page currently puts two installation paths beside each other with the version label after the network command. Readers need to choose the correct release before starting.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader chooses an installation path, the README shall identify the published release, the local candidate and its verified platform. | Compare the distribution and project guides with the installed and candidate launchers and the acceptance matrix. |
| REQ-002 | When an operator starts a fictional project, the README shall give a working CLI path to preview, explicitly approve and reopen the manager brief. | Use a disposable home and project with the verified local payload. Confirm the preview grants no work and the brief returns after restart. |
| REQ-003 | When an operator considers a host or private review, the README shall distinguish tested host actions from outstanding permissions and link the supporting records. | Check linked files, inspect the local pilot handoff and compare client claims with B17. |

## Scope

- In scope are the root README, navigation, version and platform labels, first-run commands, authorization boundaries and the handoff record.
- Exclude runtime changes, installed project changes, real evidence, live providers, release publication and unrelated intake work.

## Locked decisions

- Keep the example local and opt-in. Link the full guide for host registration, upgrades and rollback. Preserve the existing distribution channel.

## Recon

No active bulletins. Reviewed B16–B18 records, the project and distribution guides, first-start and exploration-ledger documentation. The native ARM64 candidate provides a private review and four offline images. The published installer remains on 1.2.0. A connected client alone cannot establish a reviewer or grant a check.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-handoff.spec.md`

## Log

- 2026-12-22: opened.

- 2026-12-22. Verified the README walkthrough in two shells, including one approved receipt and an identical brief after restart. Built the standalone worker and runtime from the staged tree. See the [rehearsal and gate results](../../pipeline/completed/blue-handoff.notes.md).
