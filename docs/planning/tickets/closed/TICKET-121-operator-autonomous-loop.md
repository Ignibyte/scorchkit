---
title: TICKET-121-operator-autonomous-loop
status: done
ticket_number: 121
type: feature
created: 2026-12-23
closed: 2026-12-23
intake:
pipeline_spec: docs/planning/pipeline/completed/operator-autonomous-loop.spec.md
---

# Generic autonomous operator loop discover not follow

## Summary

Replace the hard-coded Juice Shop operator persona with a generic "discover, don't follow" persona,
bound the OMP run with time/cost budgets, and prove the generic operator still clears the Juice Shop
baseline with no target-specific payload baked in.

## Why

The one live win (TICKET-120) was guided: the persona handed the operator the exact SQLi payload. To
climb a ladder of unseen targets, the operator must reconnoiter and plan from the engagement alone.
This is rung 1 of the progressive-VM path (roadmap E6).

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator persona ships, it shall contain no target-specific host, port, path, or exploit payload. | Offline pattern assertion over `operator.md`. |
| REQ-002 | When `engage` launches the operator, it shall apply a bounded time and cost budget. | Offline test: `engage` wires `--max-time`/`--max-cost`. |
| REQ-003 | When a tool call is refused, the operator shall adapt and not repeat the identical refused call. | Live-run observability review. |
| REQ-004 | When run against the Juice Shop baseline with the generic persona, the operator shall still obtain an admin JWT. | Live baseline run observability. |

## Scope

- In: generic `operator.md`; `--max-time`/`--max-cost` wiring; Juice Shop crib → test fixture; offline persona/budget test; live baseline validation run.
- Out: new tools, scorer (122), ladder (123), tool growth (124), multi-model roles (E3).

## Locked decisions

- OMP-native loop bounded by budgets (no ScorchKit loop engine).
- Generic persona ships; Juice Shop crib becomes a test fixture.
- REQ-004 validated by a manual live run, not a gate test.

## Recon

- Live run proved OMP loops to completion natively (18 ledger-runs / 621 events).
- OMP budget flags confirmed: `--max-time`, `--max-cost` (print mode exits 3 on cost cap).
- `engage` already derives the delegated allowlist and confines the surface (TICKET-120).

## Notes

- Active pipeline: `docs/planning/pipeline/completed/operator-autonomous-loop.spec.md`

## Log

- 2026-12-23: opened.
