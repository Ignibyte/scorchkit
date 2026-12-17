---
title: Reconcile packaged and repository skills against reviewed transports and host evidence
pipeline_id: 2a5d21c2-7d11-4221-9e84-063663564a0e
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-057
ticket_doc: docs/planning/tickets/closed/TICKET-057-host-readiness.md
aar: docs/planning/knowledge/aar/AAR-057-host-readiness.md
created: 2026-12-17
---

# Reconcile packaged and repository skills against reviewed transports and host evidence — spec

## Intent

Align the installed workflow instructions with the published operations and compare actual host skill, configuration and catalog observations with the reviewed release. The current server retires planning and launch operations, but some numbered skill steps still direct callers to them. A matching client name or an old trusted role cannot establish current availability or authority.

## Scope

- Implement 4A–4C. Reconcile six packaged workflows, eight repository skills, two configuration files and local MCP transport catalogs. Demonstrate a second environment with local fixtures.
- Exclude changing trusted user hook configuration, taking credentials, dispatching scans, restoring retired operations or installing optional readers.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a host proposes a packaged step, the preflight shall match its reviewed skill, operation, transport and authority against the real catalog. | Read a safe catalog operation. Refuse a retired operation, managed-only route on general stdio, unknown operation, wrong role and unapproved mutation. |
| REQ-002 | When another host reports its discovered files, the verifier shall identify missing, changed or extra content and refuse stale manifests. | Use a fresh private host copy. Change and remove instructions, restore them and reproduce a skill-bound assignment and trusted Stop. |
| REQ-003 | When the operator reads the readiness report, the responsible host, client, transport, server or backend boundary shall be identifiable without implying permission. | Link the pinned taxonomy to original descriptions, implementation and observed tests. Reject unsupported authority inputs. |
| REQ-004 | When packaged workflows are installed, all six shall describe available work and explicitly stop at unavailable steps. | Check UI metadata, negative contract cases, inventory parity, provider separation and independent dry-run behavior on synthetic inputs. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep the general and dedicated managed transports independent. Use the existing published inventory and classifications as authority for the general contract. | Bounded stdin observations and embedded reviewed files only. Stop at any requested unavailable operation. No dispatch or authorization on success. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-057-host-readiness.md`
- AAR: `docs/planning/knowledge/aar/AAR-057-host-readiness.md`
- Add an MCP-feature CLI preflight in scorchkit-cli and src/cli, using the existing tool contract and role skill bytes. Keep vendor-specific file names and the release manifest in the host adapter. Use the same bytes as panel assignments. Update packaged guidance and the contract without a new scanner or filesystem reader.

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
