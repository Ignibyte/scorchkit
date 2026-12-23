---
title: INTAKE-red-tool-catalogue-growth
status: candidate
created: 2026-12-23
ticket:
pipeline_spec:
---

# Red tool-catalogue growth (what harder targets demand)

Realizes roadmap **E7 — Vetted tool-catalogue growth**. Each new tool stays engine-gated and must be
mapped in the confinement delegation table (`integrations/project/agent/confine.py`).

## Problem or opportunity

The operator has two thin tools: `recon` (TCP connect + fingerprint) and `web_request` (exactly one
bounded HTTP request). Harder rungs need more: stateful web flows (cookies/session across requests),
broader/enumeration recon, and possibly new effect classes. Every addition must preserve the
invariants — engine is authority, bounded workers, fail-closed, everything recorded — and must extend
the delegation map so the capability→tool confinement still mirrors what the manager granted.

## Proposed outcome

One or more new engine-gated red tools added as bounded workers with append-only ledger records,
exposed through the red MCP server, authorized by the engine per engagement, and wired into
`confine.py` so a capability that grants them delegates exactly those tool names (and nothing that
lacks a worker). Opened per concrete need surfaced by a ladder rung, not speculatively.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the engine authorizes a new offensive operation, ScorchKit shall execute it only through a bounded worker that appends a checksum-chained ledger record. | Worker + ledger tests as in TICKET-114. |
| REQ-002 | When a capability granting a new tool is in the engagement, `confine.py` shall include that tool in the delegated allowlist; otherwise it shall not. | `operator_confinement.ts` derivation cases extended. |
| REQ-003 | While not delegated, the new tool shall be blocked by the deny-by-default hook. | Confinement test adds the new tool name to the blocked-set assertions. |

## Scope notes

- In: specific tools a ladder rung needs (e.g. multi-request session web, enumeration recon), their workers, engine ops, MCP exposure, confine.py mapping, confinement-test updates.
- Out: ungated or shell-based capability of any kind; tools without a bounded worker; growth beyond a demonstrated rung need.
