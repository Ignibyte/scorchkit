---
title: Display one approved status in two read-only tmux windows
pipeline_id: fb1c5129-76ea-4dcd-8be4-b6df9767f5b6
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-071
ticket_doc: docs/planning/tickets/closed/TICKET-071-status-windows.md
aar: docs/planning/knowledge/aar/AAR-071-status-windows.md
created: 2026-12-19
---

# Display one approved status in two read-only tmux windows — spec

## Intent

Show one approved review-status screen in two read-only tmux windows. Confirm the screen independently and clear it on detach before asking the operator about a new display.

## Scope

- Include a separate local operator viewer, explicit display and executable pins, a new isolated server, bounded redacted audit events, a public end-to-end rehearsal and documentation.
- Exclude any pre-existing session, agent control, prompt or key forwarding, private evidence ingestion, provider access, model assignments and product work.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator supplies approved terminal bytes and the checked tmux digest, the viewer shall display the same screen in both role windows. | Compare captures in a fresh isolated server and confirm both panes have no terminal process. |
| REQ-002 | When the operator detaches, the viewer shall clear both screens and history before it can show the approved view again. | Use a real read-only client. Reattach after explicit confirmation, then withdraw approval and check cleanup. |
| REQ-003 | When one window is missing, the viewer shall preserve the approved display in the remaining window and identify the unavailable window. | Remove each disposable window in turn and compare the surviving display and source. |
| REQ-004 | When the display is invalid, interrupted or unapproved, the viewer shall withhold it and preserve the offline report. | Check invalid pins, untrusted controls, changed records, real terminal interruption and independent CLI replay. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Allow only an exact approved terminal projection. Print into two empty panes without an attached program. | A read-only client and a new private server ensure the screen cannot issue commands or initiate analysis. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-071-status-windows.md`
- AAR: `docs/planning/knowledge/aar/AAR-071-status-windows.md`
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
