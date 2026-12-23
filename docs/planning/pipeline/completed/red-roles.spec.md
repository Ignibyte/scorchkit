---
title: Red Team roles and the engine-gated offensive operation substrate
pipeline_id: 89823569-18dd-4867-953d-6cd156716b87
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-114
ticket_doc: docs/planning/tickets/closed/TICKET-114-red-roles.md
aar: docs/planning/knowledge/aar/AAR-114-red-roles.md
created: 2026-12-22
---

# Red Team roles and the engine-gated offensive operation substrate — spec

> **Scope correction (2026-12-23).** This spec was first written for a narrow "roles + readiness
> only, no dispatch, `effect_denied` gap" increment. It was rewritten to the code that actually
> shipped under TICKET-114 (and the `TICKET-114`-labelled tests): the full engine-gated offensive
> substrate. There is no `effect_denied` gap in the code. See the completed notes' correction
> banner and `PR-scorchkit-record-matches-code-001`.

## Intent

The first delivered round of the [Red Team engagement series](../../intake/INTAKE-red-team-engagement.md).
Add Red Team roles and the engine-gated offensive-operation substrate to the already-built
managed-review framework: offensive roles with a declared per-role effect ceiling; a closed
offensive `Operation` catalog bound to the `scorchkit_policy` effect kernel; an engagement→kernel
authorization bridge in which the **engine is the sole authority**; an attested, tamper-evident
recon-run ledger; and bounded, fail-closed recon and web workers. The agent model can never
invoke an offensive operation as a tool — offensive ops are never `callable`; only the engine's
`recon`/`web` command dispatches an authorized operation, and only after the kernel authorizes
the capability and effect class for an in-scope target. The delegation, budget, lease and
lifecycle machinery is reused unchanged.

## Scope

- In:
  - Red variants on the project `Role` enum with `examines` red criterion kinds, a per-role
    effect ceiling (`Role::ceiling`), and `Role::gated` for access/credential/exploit/lateral.
  - A closed offensive `Operation` catalog with an `Effect` label bound to
    `scorchkit_policy::EffectClass`; the `capabilities/v1` projection extended with
    `offensive`/`effect`/`gated`/`engagement_authorized`/`allowed`/`gaps`, with offensive ops
    never placed in `callable`.
  - The engagement bridge: `EngagementSpec` (inert operator scope data) → a fail-closed
    `scorchkit_policy::Engagement`, and `authorize_offensive`, the engine-authority gate.
  - `Request::Recon`/`Request::ReconHistory` dispatch and the append-only, checksum-chained
    `review.recon_runs` ledger (`scorchkit.recon-record/v1`) in the template migration.
  - Bounded, fail-closed workers in `integrations/defense`: a TCP-connect recon sweep (`recon.rs`)
    and one bounded HTTP/1.1 request (`web.rs`), selected by `main.rs` subcommand, carried in the
    pinned worker image (`defense.py`/`package.py`/`worker.id`).
  - The host installer: `OFFENSIVE` grant names, a red session wrapper (`recon`/`web`/`red-mcp`/
    `recon-history`, `--allow`, `--engagement`) that requires the engine's `allowed` row before
    dispatch.
  - Integration tests through the public project interface (`capabilities.py`, `managed.py`,
    `worker.py`), including the two-arm proof and the engagement-bridge end-to-end.
- Out: live model orchestration of the loop (R5); targets outside the sealed lab (R6);
  credential-use **execution** (`credential_probe` ships with no worker executor); lateral-movement
  execution; any scanner, model or payload beyond the bounded recon/web workers.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a red role is declared, ScorchKit shall resolve recon/mapping (active_safe) and validation (intrusive) with their effect ceilings and resolve access/credential/exploit/lateral as present but gated. | Seat projections expose `role`/`ceiling`/`gated` per role; enabled roles carry a ceiling, gated roles report `gated:true`. |
| REQ-002 | While the capability catalog is resolved, ScorchKit shall never place an offensive operation in `callable`, so the model can never invoke one as a tool. | `capabilities.py`: no offensive op appears in `callable`, even when granted and engagement-authorized. |
| REQ-003 | When an offensive run is requested, ScorchKit shall re-derive a fail-closed `scorchkit_policy::Engagement` from the operator engagement and the live footprint and authorize through that kernel, never trusting a host authorization claim, and shall fail closed (`missing_footprint`/`missing_grant`/`missing_engagement`) otherwise. | `authorize_offensive` tests: missing footprint → `missing_footprint`; no engagement grant → `missing_engagement`; valid grant + in-scope target → authorized fact block. |
| REQ-004 | When an engagement is evaluated for an operation, ScorchKit shall authorize it only if the engagement grants the operation's capability and effect class for an in-scope (allow, not deny) target and is enabled and unexpired; gated classes (credential_test, exploit) are authorized only when the operator writes that effect class in. | Two-arm: recon/validation allowed with a matching engagement; `exploit_attempt` denied by an intrusive-only engagement; no op `engagement_authorized` without an engagement. |
| REQ-005 | When an offensive run is authorized, ScorchKit shall append the authorized record to the append-only `review.recon_runs` ledger chained by checksum over the prior tip, and re-verify the chain on read. | `recon-record/v1` returns `ordinal` + `checksum`; `ReconHistory` reports `verified:true`, and flips to false on an edited row. |
| REQ-006 | When a red role examines a criterion, ScorchKit shall confine it to its own red criterion kinds and deny the blue BUILD/TENANT/SESSION/AUDIT and build/sbom/provenance/reports/configuration criteria. | `examines`: red roles return false for every blue criterion and true only for their own kinds. |
| REQ-007 | When a manager delegates a red role, ScorchKit shall constrain the child to the intersection of its own and its ancestors' remaining authority. | Reuse the enforcement delegation regression (chain/below/live) with a red role; reject role change, expansion and over-limit delegation. |
| REQ-008 | When the offensive operation set or grants change, ScorchKit shall change the capability binding and keep the projection redacted and free of private paths. | `canonical_json_sha256` binding differs across operation/grant sets; redaction canary absent. |
| REQ-009 | When a worker runs, ScorchKit shall keep it bounded and fail-closed: recon is an unprivileged connect sweep (≤64 ports, banners as length + digest only), web is one bounded HTTP/1.1 request (framing headers reserved, bounded body/response, no redirects/cookies), each returning nothing on error and holding no network unless the launcher attaches an authorized range. | `recon.rs`/`web.rs` unit bounds; `worker.py` dispatch regression; `--network=none` connect failure is closed. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | The engine is the sole effect authority: the runtime builds a fail-closed `Engagement` from inert operator data and asks the kernel; a host authorization claim is never trusted. | Ground rule — engine is authority, never the model (owner decision 2026-12-22). |
| 2 | Offensive operations are never `callable` MCP tools; they are dispatched only by the engine's `recon`/`web` command. | The model reasons but only vetted engine-gated tools act; no arbitrary execution. |
| 3 | Gated effect classes are denied by default (an ordinary engagement omits them) and allowed only when the operator writes the effect class in — one uniform authorization path, no special hard-deny gap. | Simpler and harder to misread than a separate `effect_denied` branch. |
| 4 | Every engine-authorized run is appended to a tamper-evident, append-only ledger before dispatch. | Ground rule — everything recorded; attested, replayable evidence. |
| 5 | Workers are bounded, fail-closed, and network-contained (`--network=none` default); recon is connect-only with digest-only banners, web is a single bounded stateless request. | Capability is the hard gate; containment is structural, not a worker opt-in. |
| 6 | The `Operation` catalog is closed and exhaustive; an operation is requirement inventory, not authorization. | Preserves the no-arbitrary-operation invariant. |

## Linked artifacts

- Intake: `docs/planning/intake/INTAKE-red-team-engagement.md`
- Ticket: `docs/planning/tickets/closed/TICKET-114-red-roles.md`
- AAR: `docs/planning/knowledge/aar/AAR-114-red-roles.md`
- Code: `integrations/project/runtime/src/managed/policy.rs` (roles, examines, ceiling/gated),
  `integrations/project/runtime/src/capabilities.rs` (Effect/Operation catalog, EngagementSpec,
  `authorize_offensive`, `Context::resolve`), `integrations/project/runtime/src/main.rs`
  (`Request::Recon`/`ReconHistory`), `integrations/project/template/.scorchkit/migrate.sql`
  (`review.recon_runs`), `integrations/defense/src/{recon.rs,web.rs,main.rs}` (workers),
  `integrations/project/installer/capabilities.py` (OFFENSIVE names, red session wrapper)
- Kernel: `crates/scorchkit-policy` (`EffectClass`, `Capability`, `Engagement`, `ScopeRule`,
  `PolicyTarget`) — already committed; this ticket binds the runtime to it.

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
