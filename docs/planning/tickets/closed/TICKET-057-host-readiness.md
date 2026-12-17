---
title: TICKET-057-host-readiness
status: done
ticket_number: 057
type: feature
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/host-readiness.spec.md
---

# Reconcile packaged and repository skills against reviewed transports and host evidence

## Summary

Align the installed workflow instructions with the published operations and compare actual host skill, configuration and catalog observations with the reviewed release.

## Why

The current server retires planning and launch operations, but some numbered skill steps still direct callers to them. A matching client name or an old trusted role cannot establish current availability or authority.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a host proposes a packaged step, the preflight shall match its reviewed skill, operation, transport and authority against the real catalog. | Read a safe catalog operation. Refuse a retired operation, managed-only route on general stdio, unknown operation, wrong role and unapproved mutation. |
| REQ-002 | When another host reports its discovered files, the verifier shall identify missing, changed or extra content and refuse stale manifests. | Use a fresh private host copy. Change and remove instructions, restore them and reproduce a skill-bound assignment and trusted Stop. |
| REQ-003 | When the operator reads the readiness report, the responsible host, client, transport, server or backend boundary shall be identifiable without implying permission. | Link the pinned taxonomy to original descriptions, implementation and observed tests. Reject unsupported authority inputs. |
| REQ-004 | When packaged workflows are installed, all six shall describe available work and explicitly stop at unavailable steps. | Check UI metadata, negative contract cases, inventory parity, provider separation and independent dry-run behavior on synthetic inputs. |

## Scope

- Implement 4A–4C. Reconcile six packaged workflows, eight repository skills, two configuration files and local MCP transport catalogs. Demonstrate a second environment with local fixtures.
- Exclude changing trusted user hook configuration, taking credentials, dispatching scans, restoring retired operations or installing optional readers.

## Locked decisions

- Keep the general and dedicated managed transports independent. Use the existing published inventory and classifications as authority for the general contract.

## Recon

- No active bulletins. The router filters a larger historical list down to 22 published general operations. Dedicated review publishes only two on its own session. The package contract still enforces older semantic mapping and focused-stop behavior. Preserve those checks while adding restrictions on executable steps. Use the existing host checkpoint store unchanged.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/host-readiness.spec.md`

## Log

- 2026-12-17: opened.
