---
title: Extend managed inventory review and isolate the local client
pipeline_id: 3246a719-bbe5-4095-927e-f959eb5cacad
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-038
ticket_doc: docs/planning/tickets/closed/TICKET-038-isolated-inventory.md
aar: docs/planning/knowledge/aar/AAR-038-isolated-inventory.md
created: 2026-12-16
---

# Extend managed inventory review and isolate the local client — spec

## Intent

Verify the local inventory workflow on the approved product, add two passive formats and isolate the managed client on the Linux deployment host.

## Scope

- In scope are authenticated review of retained Cargo and npm lockfiles, CycloneDX and SPDX inventories, grant-aware guidance and a local systemd deployment with separate identities.
- External scanner execution, remote access, vulnerability analysis, publishing, changes to the product and a general-purpose agent environment are excluded.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When given the approved local product lockfiles, the review shall return counts matching an independent reading of each input. | Pin file digests, verify the saved decisions in a fresh reader session, then remove disposable inputs. |
| REQ-002 | When npm lock v2 or v3 is supplied, the source module shall count node_modules installation records separately from the root and workspace definitions. | Exercise nested, linked, scoped and empty cases plus ambiguous or invalid inputs. |
| REQ-003 | When SPDX 2.2 or 2.3 JSON is imported, the review shall count the explicit package list with imported provenance. | Compare empty, nonempty, malformed and unsupported examples through the public service. |
| REQ-004 | When a managed client asks for guidance, the catalog shall describe each format, its counting rule, current eligibility and import-only tool hints. | Check catalog, current grants, MCP steps, citation, restart and rendered labels for new and earlier formats. |
| REQ-005 | When the isolated client runs, the host shall give it only an inherited review stream and its fixed executable in a private environment. | Test shell, credential, store, writable path and network denials in a real disposable Linux sandbox alongside successful MCP traffic. |
| REQ-006 | When the local broker starts, the deployment shall confine it to a private socket, one named input, a dedicated service identity and bounded resources. | Verify unit loading, socket permissions, actual review access, rejection of unbound requests, shutdown and cleanup. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Passive, retained inventory only | Limits review to the authorized local inputs. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-038-isolated-inventory.md`
- AAR: `docs/planning/knowledge/aar/AAR-038-isolated-inventory.md`
- Architecture: docs/architecture/team-service.md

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
