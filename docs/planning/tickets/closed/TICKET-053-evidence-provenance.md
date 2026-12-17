---
title: TICKET-053-evidence-provenance
status: done
ticket_number: 053
type: feature
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/evidence-provenance.spec.md
---

# Bind control evidence to approved producers and trace distinct observations

## Summary

Pin control producers, show revoked evidence and distinguish source observations from reviewer opinions.

## Why

A version label or repeated summary cannot identify the producer bytes or supply another independent check.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a producer policy is supplied, the control reader shall bind the approved producer, executable and rules digests to the plan and signed result. | Use a disposable signing identity and replace harmless same-version bytes, the issuer, plan and artifact. |
| REQ-002 | When an approved producer is revoked, the reader shall identify affected checks and withdraw current reliance without deleting history. | Compare signatures, coverage and snapshots before and after a host revocation. |
| REQ-003 | When specialists cite one source, the report shall show the single observation and separate opinions and formal control evidence. | Exercise the same artifact through two distinct assignments in JSON and HTML. |
| REQ-004 | When a producer policy is absent, existing records shall keep their plan, signature and Stop identities. | Replay the previous signed and stopped fixtures and direct the operator to the linked design references. |

## Scope

- Implement foundation 1B, 1C and 1D in the existing passive reader, CLI, reports, guides and integration scenarios.
- Exclude fetching, opening producer paths, key enrollment, external product records and agent dispatch.

## Locked decisions

- Use bounded digest identities and preserve previously pinned v1 records.

## Recon

- No active bulletins. The evidence matcher verifies complete case sets and the lineage reader withdraws affected passes after replacement. Use both patterns and keep historical observations linked to their source.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/evidence-provenance.spec.md`

## Log

- 2026-12-17: opened.
