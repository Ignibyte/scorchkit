---
title: INTAKE-blue-reports
status: promoted
created: 2026-12-21
ticket: TICKET-103
pipeline_spec: docs/planning/pipeline/completed/blue-reports.spec.md
---

# Reconcile saved static and runtime analysis reports

**B09** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Evidence reader maintainer

Depends on [B03](../tickets/closed/TICKET-096-blue-worker.md), [B04](../tickets/closed/TICKET-097-blue-ledger.md), [B05](../tickets/closed/TICKET-099-blue-manager.md).

## Problem or opportunity

Existing code-analysis and runtime reports have different origins and coverage. A common summary needs to preserve that difference without copying sensitive material into chat.

## Proposed outcome

Accept an explicitly selected, bounded SARIF 2.1.0 summary and the existing saved-findings projection. Identify the producer, version, completed runs, scope, omissions, original digest and revision or deployment if independently known. Compare reported totals, duplicates and decision history. Distinguish static, runtime and unknown sources. Keep external claims separate from ScorchKit proof.

Reuse or review [saved-findings.md](../../../docs/guide/saved-findings.md) · [checked.json](../../../tests/fixtures/reviews/checked.json) · [application-security-evidence.md](../../../docs/architecture/application-security-evidence.md) · [sarif.rs](../../../src/report/sarif.rs).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator selects a saved assessment, ScorchKit shall associate each summary with its source and applicable release. | Use synthetic static and runtime summaries with the same issue identifier and different provenance. Verify separate sources. |
| REQ-002 | When a report is empty, incomplete, malformed or from another revision, ScorchKit shall distinguish the condition from verified coverage. | Compare zero results, incomplete collection, unknown completion, wrong environment and missing source identity. |
| REQ-003 | When the same record is supplied twice, ScorchKit shall retain one source with both review references. | Replay identical bytes and overlapping distinct reports. Preserve each producer's own labels. |
| REQ-004 | When a summary contains sensitive content or instructions, ScorchKit shall exclude unapproved content from every shared view. | Test private strings, URLs and nested external references. Verify no file resolution, requests or actions. |

## Scope notes

Read retained reports only. No target contact, vulnerability discovery, extraction of raw code or requests, external artifact loading or execution of report instructions. Unsupported input yields a gap.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B10](../tickets/closed/TICKET-104-blue-configuration.md).
