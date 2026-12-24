---
title: INTAKE-external-range-hard-tier
status: candidate
created: 2026-12-24
ticket:
pipeline_spec:
---

# External range — hard tier (multi-service + real CVEs)

The realistic end of [[INTAKE-external-offensive-range]]. Depends on [[INTAKE-ladder-compose-bringup]].

## Problem or opportunity

The hardest, most realistic targets are multi-service and CVE-specific. They need compose bring-up and
careful per-scenario objectives.

## Proposed outcome

Ranked compose rungs:
6. crAPI (OWASP, its own compose) — API / business-logic, multi-service.
7. Vulhub `vulhub/vulhub` CVE environments (e.g. a sub-ladder: an easy RCE, a deserialization, Log4Shell) — real CVEs, per-scenario objectives.
Each rung: contained compose stack, scorer-checkable objective, engine-gated engagement.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | Each compose rung shall run only on the internal range and tear down with no residue. | Network + disposable verification. |
| REQ-002 | Each CVE rung shall name the CVE and a concrete success objective_regex. | Ladder review; scorer. |

## Scope notes

- In: tiers 6-7 as compose rungs with objectives.
- Out: the compose mechanism itself ([[INTAKE-ladder-compose-bringup]]); the single-image tiers ([[INTAKE-external-offensive-range]]).
