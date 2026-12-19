---
title: Keep ordinary text local in the OMP review panel
pipeline_id: c3b86b3b-ab6b-4c69-a864-7adb4abb00a0
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-064
ticket_doc: docs/planning/tickets/closed/TICKET-064-omp-input.md
aar: docs/planning/knowledge/aar/AAR-064-omp-input.md
created: 2026-12-19
---

# Keep ordinary text local in the OMP review panel — spec

## Intent

Show local command guidance when an operator enters ordinary text in the synthetic OMP panel.

## Scope

- In scope are the input handler, real tmux regression, operator guide and ticket records.
- No network policy changes, chat provider, credential access or model fallback.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator enters ordinary text, the panel shall handle it locally and show command guidance without starting provider retries. | Send ordinary text in the installed tmux session and inspect the response. |
| REQ-002 | When an operator enters a review command afterward, the panel shall still support doctor, a round and replay. | Continue the public tmux suite through restart, close and independent comparison. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the pinned OMP input event result. | Explicit consumption stops the ordinary chat path. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-064-omp-input.md`
- AAR: `docs/planning/knowledge/aar/AAR-064-omp-input.md`
- Architecture: docs/architecture/host-readiness.md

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
