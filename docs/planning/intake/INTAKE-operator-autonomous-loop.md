---
title: INTAKE-operator-autonomous-loop
status: candidate
created: 2026-12-23
ticket:
pipeline_spec:
---

# Generic autonomous operator loop (discover, don't follow)

Realizes roadmap **E6 — Engagement loop controller**; builds on the delivered confinement
(TICKET-120) and offensive substrate (TICKET-114).

## Problem or opportunity

The operator persona (`integrations/project/agent/operator.md`) hard-codes the Juice Shop mission
and the exact SQLi payload. The one successful live run was therefore *guided*, not autonomous: it
proves the rails, not discovery. To climb a ladder of harder, unseen targets we need a generic
operator that plans and adapts from the engagement alone, with a bounded loop that stops on success,
scope exhaustion, or a step budget rather than a scripted 4-step plan.

## Proposed outcome

A target-agnostic operator persona plus a bounded engagement loop: given only the engagement
(target + delegated capabilities/effects) and a goal, the operator reconnoiters, forms and revises a
plan, calls only delegated engine-gated tools, and terminates deliberately. No target-specific
payloads baked into the persona. The Juice Shop crib sheet moves to a fixture used only by tests.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When launched with an engagement and goal, ScorchKit shall run an operator whose persona contains no target-specific host, port, path, or payload. | Persona inspection; run against a target not named in any prompt. |
| REQ-002 | While the goal is unmet, the operator shall iterate (recon → plan → act → observe) until success, scope exhaustion, or a configured step budget, then stop and report. | Observability shows bounded iteration and a deliberate terminal state. |
| REQ-003 | When a tool is refused (engine or confinement), the operator shall adapt within scope and shall not loop on the refused call. | Deny events present without repeated identical retries. |

## Scope notes

- In: generic persona, bounded loop controller, step/▸turn budget, terminal-state reporting, moving the Juice Shop script to a test fixture.
- Out: new tools (see [[INTAKE-red-tool-catalogue-growth]]), scoring (see [[INTAKE-engagement-scoring-harness]]), multi-model role assignment (roadmap E3).
