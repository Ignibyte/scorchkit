---
title: Keep manager and specialist subagents independent of Codex and Daybreak
pipeline_id: 2f6e572f-323d-403a-b933-50aae59941b8
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-061
ticket_doc: docs/planning/tickets/closed/TICKET-061-neutral-manager.md
aar: docs/planning/knowledge/aar/AAR-061-neutral-manager.md
created: 2026-12-18
---

# Keep manager and specialist subagents independent of Codex and Daybreak — spec

## Intent

Retire Codex and Daybreak from active workflows. Keep the manager, four independent specialists and separate closer usable on a general AI host through saved records.

## Scope

- In scope are host packaging, provider configuration, manager instructions, active documentation and contract checks.
- Out of scope are new inference services, local user settings, changes to evidence authority and rewriting historical records.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a host loads the release, ScorchKit shall verify a vendor-independent workflow and role inventory. | Public readiness and package contracts |
| REQ-002 | When a manager coordinates saved evidence, ScorchKit shall preserve separate specialist assignments and independent closure. | Replay synthetic panel and interrupted round |
| REQ-003 | When a retired Codex configuration is supplied, ScorchKit shall reject it with migration guidance. | CLI config scenarios |
| REQ-004 | When no provider is chosen, ScorchKit shall leave inference disabled. | Fresh config and doctor output |
| REQ-005 | When a reviewer declines, the manager shall report the gap with a safe reason if available and an explicit unknown otherwise. | Walk through partial handoff |
| REQ-006 | When replaying saved history, ScorchKit shall preserve prior evidence without requiring a live connector. | Offline history regression |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | No automatic model substitution | Preserve explicit consent and provenance |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-061-neutral-manager.md`
- AAR: `docs/planning/knowledge/aar/AAR-061-neutral-manager.md`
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
