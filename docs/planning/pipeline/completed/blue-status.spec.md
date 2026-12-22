---
title: Show changes and export a private evidence report
pipeline_id: 56e10418-a6f1-4222-bd28-e81306efcbcd
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-109
ticket_doc: docs/planning/tickets/closed/TICKET-109-blue-status.md
aar: docs/planning/knowledge/aar/AAR-109-blue-status.md
created: 2026-12-22
---

# Show changes and export a private evidence report — spec

## Intent

Offer a private terminal view, structured JSON and self-contained HTML over the same authorized projection. Include project and review history, source versus deployment, evidence age, policy, exclusions, unavailable checks, opinions, next owner and closure criteria. Export only a version-bound approved excerpt. Use the existing tmux viewer solely for optional display.

## Scope

Apply disclosure approval per audience and exact revision. No external assets, provider writes, raw inventories, session transcripts or hidden report attachments. Honor withdrawal and retention.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator asks what changed, ScorchKit shall show an evidence-linked difference against the chosen previous snapshot. | Compare terminal, JSON and HTML after a redeploy and after a restart. Distinguish empty, unknown, stale and verified outcomes. |
| REQ-002 | When a review stops with gaps, ScorchKit shall show the next owner, reason and required evidence. | Simulate a missing record, refused reading and exhausted budget. Verify each is intelligible without opening logs. |
| REQ-003 | When a shared excerpt is altered, superseded or withdrawn, ScorchKit shall deny that export. | Change the audience, scope or revision and compare both supported display paths for private data. |
| REQ-004 | When the report is viewed in a constrained layout, ScorchKit shall retain readable and equivalent decisions. | Exercise narrow and forced-contrast browser checks with malicious display text and no external loads. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Project authenticated evidence once in Rust and render that selection to bounded JSON, terminal and static HTML. Include prior manager authority only for the same project and subject. | Separate current reliance from historical proof, source from deployment and input age from receipt time. Reuse the existing dependency comparison and handoff. |
| 2 | Bind a single closed-vocabulary question excerpt to the operator, exact review, release, audience digest, expiry and all three displays. Record explicit consent and irreversible withdrawal locally. | A comparison digest does not prove approval. Check the current state again on every display. Keep excerpts separate from the private manager report and use no transcripts or free-form labels. |
| 3 | Use stdout for private display and approved excerpts. Keep the existing tmux tool optional and offline. | No outgoing communication or hidden payload. Browser verification can use an isolated file and local automation. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-109-blue-status.md`
- AAR: `docs/planning/knowledge/aar/AAR-109-blue-status.md`
- [Status guide](../../../guide/review-status.md), [reports](../../../architecture/report.md), [B14](../completed/blue-recheck.notes.md) and [earlier display review](../completed/review-status.notes.md).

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
