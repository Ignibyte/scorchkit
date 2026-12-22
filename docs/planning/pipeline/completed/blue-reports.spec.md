---
title: Reconcile saved static and runtime analysis reports
pipeline_id: 013a76ee-cb40-4342-a732-308a3ffaaf0b
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-103
ticket_doc: docs/planning/tickets/closed/TICKET-103-blue-reports.md
aar: docs/planning/knowledge/aar/AAR-103-blue-reports.md
created: 2026-12-22
---

# Reconcile saved static and runtime analysis reports — spec

## Intent

Accept an explicitly selected, bounded SARIF 2.1.0 summary and the existing saved-findings projection. Identify the producer, version, completed runs, scope, omissions, original digest and revision or deployment if independently known. Compare reported totals, duplicates and decision history. Distinguish static, runtime and unknown sources. Keep external claims separate from ScorchKit proof.

## Scope

Read retained reports only. No target contact, vulnerability discovery, extraction of raw code or requests, external artifact loading or execution of report instructions. Unsupported input yields a gap.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator selects a saved assessment, ScorchKit shall associate each summary with its source and applicable release. | Use synthetic static and runtime summaries with the same issue identifier and different provenance. Verify separate sources. |
| REQ-002 | When a report is empty, incomplete, malformed or from another revision, ScorchKit shall distinguish the condition from verified coverage. | Compare zero results, incomplete collection, unknown completion, wrong environment and missing source identity. |
| REQ-003 | When the same record is supplied twice, ScorchKit shall retain one source with both review references. | Replay identical bytes and overlapping distinct reports. Preserve each producer's own labels. |
| REQ-004 | When a summary contains sensitive content or instructions, ScorchKit shall exclude unapproved content from every shared view. | Test private strings, URLs and nested external references. Verify no file resolution, requests or actions. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Review only retained SARIF 2.1.0 summaries and the existing saved projection. Keep interpretation, collection and current release evidence distinct. | An external summary can establish the result of the reconciliation only. A missing or zero count is never assurance. |
| 2 | Require explicit plan scope and source digest. Match declared static revision or runtime deployment and environment, record unknown source and completion as gaps. | A report cannot grant its own scope. Preserve original producer and version as digests, never echo report text. |
| 3 | Group repeated input bytes under their content digest with separate review citations. Compare only explicit stable identifiers. | The same identifier can occur in unrelated sources. Do not infer cross-producer equivalence or independent verification. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-103-blue-reports.md`
- AAR: `docs/planning/knowledge/aar/AAR-103-blue-reports.md`
- [Evidence architecture](../../../architecture/application-security-evidence.md), [saved projection](../../../guide/saved-findings.md) and [B08](../completed/blue-provenance.notes.md).

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
