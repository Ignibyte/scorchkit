---
title: TICKET-120-operator-confinement
status: done
ticket_number: 120
type: bug
created: 2026-12-23
closed: 2026-12-23
intake: docs/planning/intake/INTAKE-red-team-engagement.md
pipeline_spec: docs/planning/pipeline/completed/operator-confinement.spec.md
---

# Confine the engagement operator to the engine-gated red tools

## Summary

Make the engagement operator's tool access a hard, structural allowlist of exactly the two
engine-gated red MCP tools (`mcp__scorchkit_red_recon`, `mcp__scorchkit_red_web_request`), with
no OMP built-in tool reachable (`bash`, `eval`, `read`, `write`, `edit`, `glob`, `grep`, `find`,
…). The launcher must fail closed if that confinement cannot be established, and a repeatable
confinement check must prove a built-in cannot be invoked in a `-p` run.

## Why

Ground rule 4 says the model reasons but only vetted, engine-gated tools may act — no shell or
arbitrary execution, ever. Today `integrations/project/agent/engage` launches OMP with
`--config red-approve.yml --append-system-prompt operator.md` but **no `--tools`/`--no-tools`**,
so OMP loads its full default built-in toolset in addition to the red MCP tools. `red-approve.yml`
only *adds* allow-rules for the two red tools; it does not remove the built-ins. The script's own
comment ("the model only ever sees the red MCP tools") and `operator.md` ("Your only tools…") are
advisory, not enforced. A model — especially a safety-reduced one — could attempt `bash`/`edit`/
`write`. This is a latent capability-without-the-hard-gate defect in the "proven" single-operator
path; it must be structurally closed before the operator loop is exercised on any live target.

## EARS Requirements

See the spec for the authoritative table (REQ-001…REQ-004). In brief: the launched operator
exposes only the two red MCP tools and zero built-ins (001); any tool outside that set is refused,
not executed, and the refusal recorded (002); the launcher fails closed if confinement cannot be
established (003); a repeatable confinement check proves a built-in cannot be invoked (004).

## Scope

- In: the operator launch path (`integrations/project/agent/engage`, `red-approve.yml`, and the
  installer wiring that emits them); a structural tool-confinement mechanism at the OMP runtime
  (the exact flag/settings chosen empirically in design); a fail-closed confinement assertion in
  the launcher; and an automated confinement test.
- Out: the red substrate itself (TICKET-114, shipped); the engine-side authorization (already
  enforced by `authorize_offensive` + the kernel); the live-model loop logic (R5) beyond tool
  confinement; any new operator capability or model change.

## Locked decisions

- Confinement must be **structural** at the OMP runtime (a tool allowlist), not an approval
  policy or a system-prompt instruction.
- **Fail closed**: if the confinement cannot be established (flag/hook not applied), the launcher
  aborts rather than launching with built-ins reachable.
- The two engine-gated red MCP tools are the complete operator tool allowlist; all OMP built-ins
  are removed.

## Recon

- Launcher: `integrations/project/agent/engage` — the `omp -p --mode json --config
  /etc/scorchkit/red-approve.yml --append-system-prompt … --model …` invocation; no `--tools`.
- Approval policy: `integrations/project/agent/red-approve.yml` — adds allow-rules only.
- Persona: `integrations/project/agent/operator.md` — advisory "your only tools".
- MCP wiring: `.mcp.json` written by `engage` (the `scorchkit-red` stdio server).
- Enforcement mechanism reference: `docs/research/engagement-operator-E1-enforcement.md`
  (OMP `tool_call` hook blocks via `{block:true, reason}`; fail-open-on-bad-hook-path footgun).

## Notes

- Active pipeline: `docs/planning/pipeline/completed/operator-confinement.spec.md`
- Running notes: `docs/planning/pipeline/active/operator-confinement.notes.md`

## Log

- 2026-12-23: opened.
