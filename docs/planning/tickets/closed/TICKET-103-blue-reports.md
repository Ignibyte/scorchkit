---
title: TICKET-103-blue-reports
status: done
ticket_number: 103
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-reports.md
pipeline_spec: docs/planning/pipeline/completed/blue-reports.spec.md
---

# Reconcile saved static and runtime analysis reports

## Summary

Accept an explicitly selected, bounded SARIF 2.1.0 summary and the existing saved-findings projection. Identify the producer, version, completed runs, scope, omissions, original digest and revision or deployment if independently known. Compare reported totals, duplicates and decision history. Distinguish static, runtime and unknown sources. Keep external claims separate from ScorchKit proof.

## Why

Existing code-analysis and runtime reports have different origins and coverage. A common summary needs to preserve that difference without copying sensitive material into chat.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator selects a saved assessment, ScorchKit shall associate each summary with its source and applicable release. | Use synthetic static and runtime summaries with the same issue identifier and different provenance. Verify separate sources. |
| REQ-002 | When a report is empty, incomplete, malformed or from another revision, ScorchKit shall distinguish the condition from verified coverage. | Compare zero results, incomplete collection, unknown completion, wrong environment and missing source identity. |
| REQ-003 | When the same record is supplied twice, ScorchKit shall retain one source with both review references. | Replay identical bytes and overlapping distinct reports. Preserve each producer's own labels. |
| REQ-004 | When a summary contains sensitive content or instructions, ScorchKit shall exclude unapproved content from every shared view. | Test private strings, URLs and nested external references. Verify no file resolution, requests or actions. |

## Scope

Read retained reports only. No target contact, vulnerability discovery, extraction of raw code or requests, external artifact loading or execution of report instructions. Unsupported input yields a gap.

## Locked decisions

- Review only retained SARIF 2.1.0 summaries and the existing saved projection. Keep interpretation, collection and current release evidence distinct.
- Require explicit plan scope and source digest. Match declared static revision or runtime deployment and environment, record unknown source and completion as gaps.
- Group repeated input bytes under their content digest with separate review citations. Compare only explicit stable identifiers.

## Recon

Read the B08 and B05 records, saved-findings guide and checked fixture, imported projection and decision replay, original SARIF writer and application evidence contract. Use the existing imported replay unchanged through a shared path. Validate duplicates and bounded completion before projecting. Keep external values inert and privately retained by the operator.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-reports.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Replayed synthetic retained summaries over scoped MCP and CLI and grouped their receipts after restart. See [inspection and validation](../../pipeline/completed/blue-reports.notes.md).
