---
aar: AAR-114-red-roles
ticket: TICKET-114
pipeline: red-roles
status: submitted
opened: 2026-12-22
submitted: 2026-12-23
effectiveness: 3
---

# AAR-114 — Add Red Team roles and offensive operation catalog to the project panel

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-policy-before-effects-001 | SECURITY.md / knowledge register | Yes — authorize the effect class before any client/worker; realized by `authorize_offensive` and the `missing_engagement` gap. |
| PR-scorchkit-enforcement-two-arm-proof-002 | AAR-009 | Yes — R1 proves both an enabled-role accept and a gated-role deny through the projection. |
| PR-scorchkit-effect-contract-single-source-001 | AAR-006 | Yes — keep the offensive Operation catalog closed and exhaustive, fail on drift. |
| PR-scorchkit-credential-use-separate-grant-001 | AAR-008 | Yes — supports gating the credential role until a separate grant exists (R7). |
| PR/BF-scorchkit-applicable-roster-001 | AAR-107 | Yes — red roles join the panel roster via the formal reader; gated roles resemble an approved exclusion. |
| PR/BF-scorchkit-footprint-origin-001 | AAR-094 | Context — footprint-aware vs blind-recon distinction for later red tickets. |

> **Scope correction (2026-12-23).** The ticket, spec, and this AAR were first written for a
> narrow "R1 = roles + readiness only, no dispatch, `effect_denied` gap" increment. The code
> that actually shipped under TICKET-114 (and the tests, which are labelled TICKET-114) is the
> full engine-gated offensive substrate — the engagement→kernel bridge, `Request::Recon`
> dispatch, the tamper-evident `recon_runs` ledger, and the bounded recon/web workers. There is
> **no `effect_denied` gap** in the code. This AAR was rewritten to the code, and the
> dispatch/worker/exploit paths were adversarially inspected on 2026-12-23 (they never were
> under their true scope); findings are in the completed notes' Phase 3.5.

## What happened

TICKET-114 added the Red Team roles **and** the engine-gated offensive-operation substrate to
the already-built managed-review framework, consolidating what the code annotates as R1–R4 and
R7 semantics.

- `managed/policy.rs`: seven red `Role` variants (`Recon`/`Mapping` → `active_safe`,
  `Validation` → `intrusive`; `Access`/`Credential`/`Exploit`/`Lateral` gated), `Role::ceiling()`
  and `Role::gated()`, and `examines` confined to red criterion kinds (false for every blue
  control/kind). Both seat projections expose `ceiling`/`gated`.
- `capabilities.rs`: the `Effect` label enum **bound to `scorchkit_policy::EffectClass`**; five
  offensive `Operation` variants; `EngagementSpec` + `authorize_offensive`, which build a
  fail-closed `scorchkit_policy::Engagement` from inert operator scope data and ask the kernel
  to authorize each op (capability + effect for an in-scope target). `Context::resolve` exposes
  per-op `offensive`/`effect`/`gated`/`engagement_authorized`/`allowed`/`gaps`; offensive ops
  are **never** placed in `callable` (never MCP tools), but can be `allowed` for engine dispatch.
- `main.rs` + `migrate.sql`: `Request::Recon`/`ReconHistory` — authorize, then append the
  authorized record to the append-only, checksum-chained `review.recon_runs` ledger
  (`scorchkit.recon-record/v1`); the chain is re-verified on read.
- `integrations/defense` (`recon.rs`, `web.rs`, `main.rs`): bounded, fail-closed workers — a
  TCP-connect recon sweep (≤64 ports, banners as length+SHA only, no raw bytes) and a single
  bounded HTTP/1.1 request (methods allowlist, framing headers reserved, bounded body/response,
  no redirects/cookies). Workers hold no network unless the launcher attaches an authorized
  range (`--network=none` ⇒ every connect fails closed).
- Host installer: `OFFENSIVE` grant names + a red session wrapper (`recon`/`web`/`red-mcp`/
  `recon-history`, `--allow`, `--engagement`) that requires the engine's `allowed` row before
  dispatch.
- Validated functionally in Docker (`capabilities.py`, `managed.py`, `worker.py` green) and
  through the full delivery gate (21/21) with a worktree-matching DIFF receipt.

## Novel findings

- The guardrail is **"never an MCP tool + engine-gated dispatch + tamper-evident ledger,"** not
  "always gapped." An offensive op with a satisfied footprint, grant, engagement grant, and a
  worker executor has **empty** gaps and shows `allowed:true` — yet is still never in `callable`,
  so the model can never invoke it; only the engine's `recon`/`web` command dispatches it.
- Gated effect classes (`credential_test`, `exploit`) are not hard-blocked by a special gap;
  they are simply denied because an ordinary engagement omits that effect, and allowed only when
  the operator writes the effect class in — one uniform authorization path for every class.
- `credential_probe` has no worker executor, so it keeps `missing_worker_operation` and can
  never dispatch; `exploit_attempt` is executable and reaches the bounded web worker only when
  the engagement grants the `exploit` effect for an in-scope target.
- The installer wrapper's `describe` marks offensive ops `advertised:false`, so
  `require(callable ⊆ TOOLS)` still holds with the catalog grown from four to nine ops.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| `BF-scorchkit-red-grant-choices-001` | The host CLI `installer/capabilities.py` rejected the red grant names because `--allow choices` listed only the four packaged inventory ops. | Validate phase (harness run) |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| `PR-scorchkit-record-matches-code-001` | A pipeline record (plan/design/**inspect**/validate) must describe the code that actually ships. Here the record described a narrow roles-only increment while the full engine-gated offensive substrate (bridge, `Request::Recon` dispatch, `recon_runs` ledger, recon/web workers, exploit path) shipped — so the Phase 3.5 inspect reviewed a stale design and asserted a false "no dispatch path" invariant. Reconcile every phase doc against the full worktree diff (`git diff HEAD`, untracked files included) before `pass inspect`/`pass validate`, and re-inspect code the record under-describes. | An inspect against a stale design launders un-reviewed capability as "inspected." |
| `BF-scorchkit-macos-delivery-env-001` | Producing a delivery-gate receipt on a macOS dev host needs a canonical `TMPDIR` (the `/tmp` and `/var` symlinks fail the team-service/extension-catalog canonicalization checks), `SCORCHKIT_BROWSER` pointing at the `Google Chrome.app` binary (the UI tests only auto-probe `/usr/bin`), `OMP_BIN` pointing at the real OMP binary (not the `~/.local/bin` symlink, which `install.ts` rejects via `lstat`), and matching PostgreSQL client tools (`pg_dump`/`pg_restore`) on PATH. | A green receipt otherwise fails on environment, not code, and can be mistaken for a real defect. |

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

3 / 5. The recalled knowledge (two-arm proof, closed catalog, authorize-before-effects) is
genuinely encoded in the code and tests. The score is held down because the **pipeline record
diverged from the code**: the original plan/design/inspect/validate narrative described a narrow
roles-only increment with an `effect_denied` gap and "no dispatch path," while the shipped code
is the full engine-gated offensive substrate (bridge, dispatch, ledger, bounded workers,
exploit path). The on-record Phase 3.5 inspect therefore reviewed the wrong design and asserted
a false "no dispatch path" invariant; the real dispatch/worker/exploit code was only
adversarially inspected on 2026-12-23, after the fact. Lesson captured as a prevention rule.
