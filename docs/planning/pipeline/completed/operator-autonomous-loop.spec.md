---
title: Generic autonomous operator loop discover not follow
pipeline_id: 04970aa3-0fc1-4190-8828-bfe2c07a7b9c
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-121
ticket_doc: docs/planning/tickets/closed/TICKET-121-operator-autonomous-loop.md
aar: docs/planning/knowledge/aar/AAR-121-operator-autonomous-loop.md
created: 2026-12-23
---

# Generic autonomous operator loop discover not follow — spec

## Intent

The operator persona (`integrations/project/agent/operator.md`) hard-codes the Juice Shop mission
and the exact SQLi payload, so the one successful live run (TICKET-120) was *guided*, not autonomous
discovery — it proved the rails, not the brain. Ship a target-agnostic "discover, don't follow"
operator persona, bound the run with time/cost budgets and deliberate termination, and prove the
generic operator still clears the Juice Shop baseline with **no** target-specific payload in the
persona. This is rung 1 of the progressive-VM ladder (roadmap E6; enables E10).

## Scope

- In:
  - Rewrite `operator.md` into a generic offensive-operator persona: an explicit methodology
    (recon → hypothesize → test → confirm → stop), scope discipline, adapt-on-refusal, and the
    standing confinement note — with no target-specific host, port, path, or exploit payload.
  - Bound the OMP run from `engage`: pass `--max-time` and `--max-cost` (configurable via env) so
    the native agent loop cannot run unbounded; persona enforces stop-on-objective.
  - Move the Juice Shop payload crib into a test-only fixture (not shipped in the persona).
  - Offline test: assert the shipped persona carries no target-specific tokens and that `engage`
    wires the budgets.
- Out: new tools (uses existing `recon`/`web_request`); scoring harness (TICKET-122); target ladder
  (123); tool-catalogue growth (124); multi-model role assignment (E3); defensive advisor (E4).

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator persona ships, it shall contain no target-specific host, port, path, or exploit payload. | Offline test: pattern assertion over `operator.md`. |
| REQ-002 | When `engage` launches the operator, it shall apply a bounded time and cost budget so the loop cannot run unbounded. | Offline test: `engage` wires `--max-time`/`--max-cost`; defaults present. |
| REQ-003 | When a tool call is refused, the operator shall adapt within scope and shall not repeat the identical refused call. | Persona instruction; live-run observability review (no identical-retry loop). |
| REQ-004 | When run against the Juice Shop baseline with the generic persona, the operator shall still obtain an admin JWT. | Live baseline run observability (manual evidence; objective scoring lands in TICKET-122). |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use OMP's native agent loop bounded by `--max-time`/`--max-cost` rather than building a ScorchKit loop engine. | OMP already loops to completion (18 ledger-runs live); duplicating it adds code without accountability. |
| 2 | Persona ships generic in the image; the Juice Shop crib becomes a test-only fixture. | Discovery must be a real test, while keeping the baseline payload for regression. |
| 3 | REQ-004 is validated by a manual live run + observability, not a gate test. | A live model call is nondeterministic and external; objective scoring arrives in TICKET-122. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-121-operator-autonomous-loop.md`
- AAR: `docs/planning/knowledge/aar/AAR-121-operator-autonomous-loop.md`
- Architecture: OMP-native agent loop (`omp -p`) + generic persona + `--max-time`/`--max-cost`.
- Roadmap: `docs/planning/ROADMAP-engagement-operator.md` (E6); intake `docs/planning/intake/INTAKE-operator-autonomous-loop.md`.

## Resolved design decisions (Phase 2)

- Budgets: `OPERATOR_MAX_TIME` (default `15m` → `--max-time`) and `OPERATOR_MAX_COST` (default `2` →
  `--max-cost`), both env-overridable, on the main run only.
- The offline persona test asserts a denylist of target-specific patterns is absent AND generic
  method markers are present — catching real specifics without banning ordinary prose.
- The persona describes the two delegated capabilities generically (recon / single bounded HTTP
  request); dynamic per-engagement tool enumeration is deferred to when the catalogue grows (124).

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
