---
title: TICKET-069-saved-reconciliation
status: done
ticket_number: 069
type: docs
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/saved-reconciliation.spec.md
---

# Keep missing controls visible when a saved review is empty

## Summary

Reconcile the retained private review, terminal checkpoint and any available case history in a new private result. Demonstrate the limits of an empty export.

## Why

A complete import may contain no cases even though every required control still has a gap.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an import has zero rows and no visible history, the report shall keep missing control coverage visible. | Compare the empty fixture, workflow status, terminal state and open control count. |
| REQ-002 | When a retained review is replayed, the private report shall distinguish source status, independent proof and any repair decisions. | Compare the original and replayed snapshots against their retained pins. |
| REQ-003 | When no real receipt is available, the guide shall identify the unresolved prerequisite for closure. | Verify that an example with an empty source cannot establish a case result or a verified control. |

## Scope

- Include offline comparison of saved inputs and original reports, a private decision summary and a repeatable public example.
- Exclude case identifiers or personal data in Git, new target activity, changes to evidence, external provider access and unverified sign-off.

## Locked decisions

- Report gaps in the evidence instead of creating a fictitious passing case. An empty export cannot prove that a check ran.

## Recon

- An empty export with unknown processing cannot establish completeness.
- Preserve the stopped snapshot independently of a later fix and retest.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/saved-reconciliation.spec.md`

## Log

- 2026-12-19: opened.
