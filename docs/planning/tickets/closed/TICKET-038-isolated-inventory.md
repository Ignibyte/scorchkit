---
title: TICKET-038-isolated-inventory
status: done
ticket_number: 038
type: feature
created: 2026-12-16
closed: 2026-12-16
intake: docs/planning/intake/INTAKE-investigation-workflow.md
pipeline_spec: docs/planning/pipeline/completed/isolated-inventory.spec.md
---

# Extend managed inventory review and isolate the local client

## Summary

Verify the local inventory workflow on the approved product, add two passive formats and isolate the managed client on the Linux deployment host.

## Why

The first local product has both Cargo and npm. Its client needs a host boundary independent of protocol permissions.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When given the approved local product lockfiles, the review shall return counts matching an independent reading of each input. | Pin file digests, verify the saved decisions in a fresh reader session, then remove disposable inputs. |
| REQ-002 | When npm lock v2 or v3 is supplied, the source module shall count node_modules installation records separately from the root and workspace definitions. | Exercise nested, linked, scoped and empty cases plus ambiguous or invalid inputs. |
| REQ-003 | When SPDX 2.2 or 2.3 JSON is imported, the review shall count the explicit package list with imported provenance. | Compare empty, nonempty, malformed and unsupported examples through the public service. |
| REQ-004 | When a managed client asks for guidance, the catalog shall describe each format, its counting rule, current eligibility and import-only tool hints. | Check catalog, current grants, MCP steps, citation, restart and rendered labels for new and earlier formats. |
| REQ-005 | When the isolated client runs, the host shall give it only an inherited review stream and its fixed executable in a private environment. | Test shell, credential, store, writable path and network denials in a real disposable Linux sandbox alongside successful MCP traffic. |
| REQ-006 | When the local broker starts, the deployment shall confine it to a private socket, one named input, a dedicated service identity and bounded resources. | Verify unit loading, socket permissions, actual review access, rejection of unbound requests, shutdown and cleanup. |

## Scope

- In scope are authenticated review of retained Cargo and npm lockfiles, CycloneDX and SPDX inventories, grant-aware guidance and a local systemd deployment with separate identities.
- External scanner execution, remote access, vulnerability analysis, publishing, changes to the product and a general-purpose agent environment are excluded.

## Locked decisions

- Keep the trusted broker separate from the isolated client.

## Recon

- Reviewed the team service, review history and deployment boundary from 037.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/isolated-inventory.spec.md`

## Log

- 2026-12-16: opened.
