---
title: TICKET-114-red-roles
status: done
ticket_number: 114
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-red-team-engagement.md
pipeline_spec: docs/planning/pipeline/completed/red-roles.spec.md
---

# Red Team roles and the engine-gated offensive operation substrate

> **Scope correction (2026-12-23).** This ticket was first written for a narrow "roles +
> readiness only, no dispatch, `effect_denied` gap" increment, but the code and the
> `TICKET-114`-labelled tests deliver the full engine-gated offensive substrate. The summary,
> EARS and scope below were rewritten to the code; there is no `effect_denied` gap. See
> `PR-scorchkit-record-matches-code-001` and the completed notes' correction banner.

## Summary

Add Red Team roles and the engine-gated offensive-operation substrate to the project's
managed-review framework: offensive roles (recon/mapping → active_safe, validation → intrusive
enabled; access/credential/exploit/lateral gated) with a per-role effect ceiling; a closed
offensive `Operation` catalog bound to the `scorchkit_policy` effect kernel; an engagement→kernel
authorization bridge where the engine is the sole authority; an attested, tamper-evident
`recon_runs` ledger; and bounded, fail-closed recon and web workers. Offensive operations are
never `callable` MCP tools — only the engine's `recon`/`web` command dispatches an authorized
operation, after the kernel authorizes its capability and effect class for an in-scope target.
Reuse the delegation, budget, lease and lifecycle machinery unchanged.

## Why

The blue series (094–113) delivered the enforcement lifecycle, ledger, manager, worker and role
panel for passive inventory review. The red side needs the same orchestration for offensive
work, which requires offensive roles, an effect ceiling the blue catalog never had, an
engagement-authority gate, an attested run ledger, and bounded workers — all built on the
existing machinery rather than a parallel one, with the engine (not the model) as the authority
over every effect.

## EARS Requirements

See the spec for the authoritative table (REQ-001…REQ-009). In brief: red roles resolve with
effect ceilings and gating (001); offensive ops are never `callable` (002); the engine
re-derives a fail-closed engagement and is the sole authority (003); authorization is per
capability + effect class for an in-scope target, gated classes only when granted (004); every
authorized run is appended to a checksum-chained ledger (005); `examines` is confined to red
kinds (006); red-role delegation stays within ancestor authority (007); the capability binding
changes with op/grant sets and stays redacted (008); the recon/web workers are bounded and
fail-closed (009).

## Scope

- In: red `Role` variants + `examines` + ceiling/gated; the closed offensive `Operation` catalog
  with `Effect` labels bound to `scorchkit_policy::EffectClass`; the `EngagementSpec` →
  fail-closed `Engagement` bridge and `authorize_offensive`; the `capabilities/v1` offensive
  projection; `Request::Recon`/`ReconHistory` dispatch and the `review.recon_runs` ledger; the
  bounded recon/web workers and their packaging; the host installer `OFFENSIVE` names and red
  session wrapper; integration tests (capabilities/managed/worker), two-arm and
  engagement-bridge end-to-end.
- Out: live model orchestration (R5); targets outside the sealed lab (R6); credential-use
  execution (`credential_probe` has no worker executor); lateral-movement execution; any
  scanner, model or payload beyond the bounded recon/web workers.

## Locked decisions

- The engine is the sole effect authority; a host authorization claim is never trusted.
- Offensive ops are never `callable`; dispatch is the engine's `recon`/`web` command only.
- Gated effect classes are denied by default and allowed only when the operator writes the
  effect class into the engagement — no special hard-deny gap.
- Every authorized run is appended to the tamper-evident `recon_runs` ledger.
- Workers are bounded, fail-closed, and network-contained (`--network=none` default).
- The `Operation` catalog is closed and exhaustive; an operation is requirement inventory, not
  authorization.

## Recon

- Roles: `integrations/project/runtime/src/managed/policy.rs` — `enum Role` + `examines` +
  `ceiling`/`gated`; `Assignment`/`Guard`/`Grant` delegation reused.
- Capabilities + bridge: `integrations/project/runtime/src/capabilities.rs` — `Effect`,
  `Operation`, `EngagementSpec`, `authorize_offensive`, `Context::resolve`.
- Dispatch + ledger: `integrations/project/runtime/src/main.rs` + `.scorchkit/migrate.sql`.
- Workers: `integrations/defense/src/{recon.rs,web.rs,main.rs}`.
- Kernel: `crates/scorchkit-policy` (`EffectClass`, `Capability`, `Engagement`) — already
  committed; this ticket binds the runtime to it.

## Notes

- Pipeline spec: `docs/planning/pipeline/completed/red-roles.spec.md`
- Running notes: `docs/planning/pipeline/completed/red-roles.notes.md`

## Log

- 2026-12-22: opened.
- 2026-12-23: scope corrected to the shipped code; dispatch/worker/exploit paths inspected;
  delivery gate re-run green.
