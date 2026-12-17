---
title: Protect private handoffs and explain dated local advisory context
pipeline_id: e97d7fce-2013-4a53-a232-814379d59122
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-056
ticket_doc: docs/planning/tickets/closed/TICKET-056-private-review-context.md
aar: docs/planning/knowledge/aar/AAR-056-private-review-context.md
created: 2026-12-17
---

# Protect private handoffs and explain dated local advisory context — spec

## Intent

Apply repeatable private redaction, explain retention holds and show locally supplied dated advisory context for exact saved package matches. A private report may be reopened, circulated locally or compared later. Missing inventory, expired context and repeated redaction must be visible and safe.

## Scope

- Implement 3C–3D in the existing offline reader, both private reports, guides and public scenarios.
- Exclude live advisory services, discovery, changes to severity or case disposition, file deletion and retention scheduling.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When review text contains recognized sensitive assignments or paths, the reader shall suppress the private values consistently before JSON and HTML export. | Replay synthetic Unicode, relative, Windows and absolute path markers twice through notes, specialist history, closing text and package labels. |
| REQ-002 | When a review is active or the inventory is incomplete, the dry run shall hold cleanup and expose reasons without granting deletion. | Exercise complete, incomplete, mismatched and active inventories and a stopped session. Check that the reader writes no files. |
| REQ-003 | When a saved package match has dated local context, the report shall show the source, digest, date, priority and reason without altering the case. | Compare two synthetic snapshots, missing or stale entries and the previous replay. Compare plan, case severity, applicability inputs, coverage, remediation and Stop. |
| REQ-004 | When supplied context cannot be linked to the exact current matched inventory and case, the reader shall reject it. | Test altered package hash, replaced artifact, duplicate advisory, invalid chronology and unrelated case. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the existing text redactor plus local path protection. Treat retention as a read-only explanation and advisory context as a separate annotation. | No authority or effects from labels, metadata, priority or host-supplied timestamps. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-056-private-review-context.md`
- AAR: `docs/planning/knowledge/aar/AAR-056-private-review-context.md`
- Use focused modules in src/controls for privacy and advisory metadata. Route notes, history and counts through a shared redactor. Reuse the original saved case evidence and exact count citation for match binding. Keep advisory and retention outside verified state. Extend src/cli/controls/html.rs.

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
