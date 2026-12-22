---
title: Show which defensive checks are callable in this project
pipeline_id: 981d2173-9f9a-4c03-91b2-7a7af4201f4c
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-095
ticket_doc: docs/planning/tickets/closed/TICKET-095-blue-capabilities.md
aar: docs/planning/knowledge/aar/AAR-095-blue-capabilities.md
created: 2026-12-21
---

# Show which defensive checks are callable in this project — spec

## Intent

Expose a read-only catalog tied to the project and session. List tool identity, accepted formats, required inputs, whether a provider is required, allowed operation, last verified run and exact reason for any gap. Separate packaged, registered, advertised, allowed and successfully exercised states. Record the worker image and policy revision. Treat context changes as a reason to refresh.

## Scope

No arbitrary command or path arguments. No host PATH lookup or remote installation from a tool call.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a session starts, ScorchKit shall show exactly the project operations actually advertised. | Compare discovery with and without a bound report against the observed three and two legacy tools. |
| REQ-002 | When an operation lacks its worker, permission or input, ScorchKit shall identify the missing prerequisite. | Independently remove the image, the input and the grant. Confirm none is reported as a clean check. |
| REQ-003 | When a utility is installed but has no registered operation, ScorchKit shall exclude it from the callable list. | Use the recorded sqv and dpkg-query baseline and a Mac-only tool. |
| REQ-004 | When the image or session changes, ScorchKit shall invalidate the old readiness result. | Change the pinned ID or session, then demonstrate that a stale success cannot authorize a new operation. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use the existing offline MCP server and a shared Rust catalog. | Preserve the four input formats and one operation implementation. |
| 2 | Bind operator-selected inputs and grants at session start. | Client requests cannot choose local effects. |
| 3 | Recheck live readiness on discovery and dispatch. | Withhold results from invalidated sessions and distinguish local receipts from old measurements. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-095-blue-capabilities.md`
- AAR: `docs/planning/knowledge/aar/AAR-095-blue-capabilities.md`
- [Host readiness](../../../architecture/host-readiness.md) and [verified inventory](../../intake/INTAKE-blue-capabilities.md#verified-inventory).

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
