---
title: Guide the first Blue Team project review from the README
pipeline_id: 66baf694-f3ba-4dc9-bbcd-2da6e688e799
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-113
ticket_doc: docs/planning/tickets/closed/TICKET-113-blue-handoff.md
aar: docs/planning/knowledge/aar/AAR-113-blue-handoff.md
created: 2026-12-22
---

# Guide the first Blue Team project review from the README — spec

## Intent

Give a new operator a verified entry point for a fictional Blue Team project, with a clear choice between the local candidate and the published installer.

## Scope

- In scope are the root README, navigation, version and platform labels, first-run commands, authorization boundaries and the handoff record.
- Exclude runtime changes, installed project changes, real evidence, live providers, release publication and unrelated intake work.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader chooses an installation path, the README shall identify the published release, the local candidate and its verified platform. | Compare the distribution and project guides with the installed and candidate launchers and the acceptance matrix. |
| REQ-002 | When an operator starts a fictional project, the README shall give a working CLI path to preview, explicitly approve and reopen the manager brief. | Use a disposable home and project with the verified local payload. Confirm the preview grants no work and the brief returns after restart. |
| REQ-003 | When an operator considers a host or private review, the README shall distinguish tested host actions from outstanding permissions and link the supporting records. | Check linked files, inspect the local pilot handoff and compare client claims with B17. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Make the version and environment visible before each first-run command. | The public installer and unpublished kit have different capabilities. |
| 2 | Start with a local fictional preview and explicitly gated handoff. | A manager brief and a client connection do not authorize evidence collection. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-113-blue-handoff.md`
- AAR: `docs/planning/knowledge/aar/AAR-113-blue-handoff.md`
- [Exploration ledger](../../../architecture/exploration-ledger.md), [project guide](../../../../integrations/project/README.md), [acceptance](../../BLUE-ACCEPTANCE.md) and [pilot](../../../guide/pilot-readiness.md).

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
