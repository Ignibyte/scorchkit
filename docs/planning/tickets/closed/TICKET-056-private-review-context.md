---
title: TICKET-056-private-review-context
status: done
ticket_number: 056
type: feature
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/private-review-context.spec.md
---

# Protect private handoffs and explain dated local advisory context

## Summary

Apply repeatable private redaction, explain retention holds and show locally supplied dated advisory context for exact saved package matches.

## Why

A private report may be reopened, circulated locally or compared later. Missing inventory, expired context and repeated redaction must be visible and safe.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When review text contains recognized sensitive assignments or paths, the reader shall suppress the private values consistently before JSON and HTML export. | Replay synthetic Unicode, relative, Windows and absolute path markers twice through notes, specialist history, closing text and package labels. |
| REQ-002 | When a review is active or the inventory is incomplete, the dry run shall hold cleanup and expose reasons without granting deletion. | Exercise complete, incomplete, mismatched and active inventories and a stopped session. Check that the reader writes no files. |
| REQ-003 | When a saved package match has dated local context, the report shall show the source, digest, date, priority and reason without altering the case. | Compare two synthetic snapshots, missing or stale entries and the previous replay. Compare plan, case severity, applicability inputs, coverage, remediation and Stop. |
| REQ-004 | When supplied context cannot be linked to the exact current matched inventory and case, the reader shall reject it. | Test altered package hash, replaced artifact, duplicate advisory, invalid chronology and unrelated case. |

## Scope

- Implement 3C–3D in the existing offline reader, both private reports, guides and public scenarios.
- Exclude live advisory services, discovery, changes to severity or case disposition, file deletion and retention scheduling.

## Locked decisions

- Use the existing text redactor plus local path protection. Treat retention as a read-only explanation and advisory context as a separate annotation.

## Recon

- No active bulletins. The existing inventory reader validates count citations and immutable source digest links. The redaction register calls for checking every durable projection. Use one normalization path before note IDs or exports and a separate read-only context view.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/private-review-context.spec.md`

## Log

- 2026-12-17: opened.
