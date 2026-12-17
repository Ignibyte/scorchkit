---
title: TICKET-040-imported-reviews
status: done
ticket_number: 040
type: feature
created: 2026-12-16
closed: 2026-12-16
intake:
pipeline_spec: docs/planning/pipeline/completed/imported-reviews.spec.md
---

# Review saved Daybreak findings through ARTEX and assess beta readiness

## Summary

Import saved Daybreak metadata, review each item and report what the supplied verification evidence supports.

## Why

An inventory count cannot establish that an assessment ran or a fix worked.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When given a bounded saved Daybreak projection, ScorchKit shall bind each imported item to its repository, revision, engagement and evidence in an ARTEX finding review. | Import sample records and reopen through the saved-run contract. |
| REQ-002 | When the projection is empty, incomplete, malformed or contains duplicates, the CLI shall report missing evidence or refuse the input without printing its contents. | Exercise CLI failures, zero results and pagination. |
| REQ-003 | When an operator appends triage, remediation and verification decisions, ScorchKit shall reconstruct their ordered state against the exact parent and change. | Replay separate CLI invocations including stale and mismatched inputs. |
| REQ-004 | When checks fail or are absent, the report shall preserve the gap independently of provider status. | Compare passing, failed and pending examples. |
| REQ-005 | When evaluating release readiness, the operator guide shall distinguish a fixture pass from real assessment evidence. | Review the actual saved-record count and publish a scoped readiness decision locally. |

## Scope

- In scope are local saved metadata, evidence references, ARTEX workflow, public CLI tests and readiness documentation.
- Outside scope are new scans, target access, credentials, changes to cloud or project records, publishing and unrelated skill changes.

## Locked decisions

- Keep saved observations and operator claims separate from canonical evidence.

## Recon

- The current ARTEX ledger supports finding review and host hints. The managed inventory client retains its existing two operations.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/imported-reviews.spec.md`

## Log

- 2026-12-16: opened.
