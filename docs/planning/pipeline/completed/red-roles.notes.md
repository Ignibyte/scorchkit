---
title: Add Red Team roles and offensive operation catalog to the project panel — notes
pipeline_id: 89823569-18dd-4867-953d-6cd156716b87
---

# Red Team roles and engine-gated offensive substrate — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

> **Scope correction (2026-12-23).** Phases 1–4 below were first written for a narrow
> "R1 = roles + readiness only, no dispatch, `effect_denied` gap" increment. The code that
> actually shipped under TICKET-114 — and the tests, which carry the `TICKET-114` label — is the
> full engine-gated offensive substrate: the engagement→`scorchkit_policy` kernel bridge,
> `authorize_offensive`, the `Request::Recon`/`ReconHistory` dispatch, the tamper-evident
> `review.recon_runs` ledger, and the bounded recon/web workers in `integrations/defense`. There
> is **no `effect_denied` gap** in the code; gated classes are denied by the engagement omitting
> the effect. The design, implement, inspect, and validate sections were rewritten to the code,
> and the dispatch/worker/exploit paths were adversarially inspected for the first time on
> 2026-12-23 (Phase 3.5). The code itself was unchanged by this correction; the delivery gate was
> re-run green against the corrected record. See `PR-scorchkit-record-matches-code-001`.

## Phase 1 — Plan

- Reviewed: CONSTITUTION.md (§0 gates, §3 pipeline, §14 conventions, §15 anti-circumvention,
  §18 inspect/recall), SECURITY.md (effect classes, authorize-before-effects), the red intake,
  and the ARTEX port / exploration ledger architecture docs. Confirmed the two-authority model
  (engine is the authority; the model reasons but only vetted engine-gated tools act) and the
  owner's 2026-12-22 decision to nest the effect kernel inside the enforcement lifecycle.
- Recalled knowledge (register + comparable completed pipelines):
  - `PR-scorchkit-policy-before-effects-001` (SECURITY.md): authorize target and effect class
    before any client/subprocess. Realized by `authorize_offensive` re-deriving a fail-closed
    `scorchkit_policy::Engagement` and authorizing capability + effect for an in-scope target
    before any run is recorded or any worker is launched.
  - `PR-scorchkit-enforcement-two-arm-proof-002` (AAR-009): prove both a rejected and an accepted
    case through the production entry point. The capabilities tests assert an ungranted/
    un-engaged op denies AND an engagement-authorized op clears every gap, via capabilities/v1.
  - `PR-scorchkit-effect-contract-single-source-001` (AAR-006): one exhaustive inventory owns
    behavior classes; construction fails on drift. The offensive `Operation` catalog is closed
    and exhaustive, like the blue inventory one.
  - `PR-scorchkit-credential-use-separate-grant-001` (AAR-008): a separate exact credential-use
    grant precedes credential effects. Realized by `Capability::CredentialUse` and by
    `credential_probe` having no worker executor (it can never dispatch).
  - `PR-scorchkit-attribution-not-authorization-001` (AAR-006): a role name is not a grant. Red
    roles resolve readiness only; authority stays in the engagement + enforcement lifecycle.
  - `PR/BF-scorchkit-applicable-roster-001` (AAR-107): use the formal reader for roster
    membership; exercise exclusions and multi-source records together.
  - `PR/BF-scorchkit-footprint-origin-001` (AAR-094): never mistake a restored citation for a
    project-local measurement. `authorize_offensive` requires the live footprint (revision +
    policy) and fails closed as `missing_footprint` without it.
  - `PR-scorchkit-loopback-integration-001` (AAR-001): integration tests use loopback and assert
    real outcomes; a timeout is never success.
- Functional baseline (not validation of this change): the blue series 094–113 is committed at
  9a01da5 with a green delivery receipt.

## Phase 2 — Design (rewritten 2026-12-23 to the shipped code)

- **Effect labels bound to the kernel.** `capabilities.rs` gains `enum Effect { Passive,
  ActiveSafe, Intrusive, CredentialTest, Exploit }` (snake_case for the catalog) with
  `Effect::class() -> scorchkit_policy::EffectClass`. The runtime crate therefore depends on the
  already-committed `crates/scorchkit-policy` kernel (`Cargo.toml`/`Cargo.lock`). The kernel is
  the single source of authorization truth; the label is only a catalog projection of it.
- **Roles.** `managed/policy.rs` gains `Recon, Mapping, Validation, Access, Credential, Exploit,
  Lateral`. `Role::ceiling()` returns the strongest effect label the role may propose
  (recon/mapping → `active_safe`, validation → `intrusive`, credential → `credential_test`,
  access/exploit/lateral → `exploit`; blue roles → `passive`). `Role::gated()` is true for
  access/credential/exploit/lateral. `examines` matches only red criterion kinds and returns
  false for every blue control/kind. Manager stays universally true. Assignment/Guard/Grant and
  the chain/below/live delegation checks are reused unchanged. Both seat projections expose
  `ceiling` and `gated`.
- **Engagement bridge (engine is the authority).** `EngagementSpec` is inert operator planning
  data — `name`, `enabled`, `allow`/`deny` scope rules, granted `capabilities`/`effects`, and an
  optional concrete `target`. It carries no payload, command or credential. `EngagementSpec::
  engagement()` builds a fail-closed `scorchkit_policy::Engagement` (a malformed rule ⇒ `None` ⇒
  authorizes nothing). `authorizes(capability, effect)` asks the kernel: with a proposed target,
  the exact `authorize` decision; without one, an in-principle grant (capability + effect + a
  non-empty allowed scope, enabled, unexpired). `authorize_offensive(spec, operation, revision,
  policy)` fails closed on missing footprint, unknown op, non-executable op, no capability, no
  engagement grant, or missing target; otherwise it returns the authorized
  `{operation, capability, effect, target, engagement}` fact block.
- **Catalog projection.** `Context::resolve` (schema `scorchkit.capabilities/v1`) branches
  offensive vs inventory ops. Offensive gaps are `missing_footprint`, `missing_grant`,
  `missing_engagement` (the engagement does not authorize this capability+effect for an in-scope
  target), and `missing_worker_operation` (no worker executor). Each row carries `offensive`,
  `effect`, `gated`, `engagement_authorized`, `allowed`, `gaps`. **Offensive ops are never added
  to `callable`** — `callable` is MCP-tool-only and inventory-only — so the model can never
  invoke an offensive op as a tool; an authorized offensive op shows `allowed:true` on its own
  row and is dispatched by the engine's `recon`/`web` command. The capability `binding`
  (`canonical_json_sha256` over `[project, revision, policy, self]`) covers the new fields.
- **Dispatch + attested ledger.** `main.rs` adds `Request::Recon` and `Request::ReconHistory`.
  `Recon` validates the request id and facts size, locks the footprint, re-derives
  revision/policy, calls `authorize_offensive`, then appends `{request, recorded, project,
  binding, authorization, facts}` to the append-only `review.recon_runs` table chained by
  `canonical_json_sha256([prior_tip, record])`, returning `scorchkit.recon-record/v1`.
  `ReconHistory` replays the chain and reports a `verified` flag. `migrate.sql` adds
  `review.recon_runs` (identity ordinal, unique request id, ≤8 KiB jsonb, checksum) granted
  SELECT/INSERT to `nobody`.
- **Workers (`integrations/defense`).** `recon.rs`: an unprivileged TCP-connect sweep — ≤64
  ports, 800 ms connect / 600 ms banner timeouts, banners reported only as byte count + SHA-256,
  no raw bytes, no SYN/script/OS probe; fail-closed (`None`) on bad input. `web.rs`: one bounded
  HTTP/1.1 request — methods allowlist, framing headers (`host`/`content-length`/`connection`/
  `transfer-encoding`) reserved, printable-only host/path/headers (no CRLF), `Connection: close`,
  ≤64 KiB request body, ≤256 KiB response read, ≤32 KiB shown as lossy UTF-8 plus true length +
  SHA-256, no redirects/cookies; fail-closed on any framing/size/transport error. `main.rs`
  selects `recon`/`web` by subcommand. The worker holds no network unless its launcher attaches
  an authorized range, so on `--network=none` every connect fails closed.
- **Host installer.** `installer/capabilities.py` adds the `OFFENSIVE` grant-name tuple (kept out
  of `TOOLS`), the `recon`/`web`/`red-mcp`/`recon-history` subcommands, `--allow` over
  `[*TOOLS, *OFFENSIVE]`, and `--engagement` scope JSON; the red session wrapper requires the
  engine's `allowed` row before dispatching an op.
- Regression plan: the kit's Python harnesses (`capabilities.py`, `managed.py`, `worker.py`)
  through the shipped runtime CLI / defense-mcp service, two-arm; Rust `cargo clippy`/`check` on
  the runtime and defense crates; the full delivery gate for the core workspace receipt.

## Phase 3 — Implement (rewritten 2026-12-23 to the shipped code)

- `capabilities.rs`: `Effect` enum + `class()` kernel binding; five offensive `Operation`
  variants appended after the four inventory ops; `Operation::effect/offensive/gated/executable/
  capability`; `EngagementSpec` + `authorize_offensive`; `Context::resolve` offensive gap branch
  and `engagement_authorized`; projection rows gained `offensive`/`effect`/`gated`/
  `engagement_authorized`; `packaged` excludes offensive ops.
- `managed/policy.rs`: seven red `Role` variants; `examines` red kinds (false for blue);
  `Role::ceiling()`/`Role::gated()`; both seat projections expose `ceiling`/`gated`.
- `main.rs` + `migrate.sql`: `Request::Recon`/`ReconHistory`; `review.recon_runs` ledger.
- `integrations/defense`: `recon.rs`, `web.rs`, `main.rs` subcommands; `defense.py`/`package.py`/
  `worker.id` carry the recon/web tools in the pinned worker image.
- `installer/capabilities.py` + `tests/capabilities.py`: `OFFENSIVE` names, red session wrapper,
  and the red catalog + two-arm + engagement-bridge assertions.
- Design deviations: dropped the planned `Role::is_red()` helper (unused; the gate denies
  warnings). `credential_probe` ships with no worker executor by design, so it keeps
  `missing_worker_operation` and can never dispatch.
- Self-review: `cargo check`/`cargo clippy --all-targets` clean on the runtime and defense
  crates; functional harnesses green (Phase 4).

## Phase 3.5 — Inspect ledger (re-run 2026-12-23 against the dispatch/worker/exploit code)

The original inspect reviewed the narrow roles-only design and asserted "no dispatch path
exists" — false for the shipped code. This is a fresh adversarial pass over the code that
actually ships.

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Security | Is `authorize_offensive` fail-closed? | High | Resolved: returns `Err` on missing footprint, unknown op, non-executable op, no capability, no engagement grant, or missing target; authorizes only through the kernel's `authorize`/in-principle check. No `Ok` without an explicit engagement grant for an in-scope target. |
| 2 | Security | Can the model reach an offensive effect as a tool? | High | Resolved: offensive ops are never placed in `callable`; `callable` is inventory-only and drives the MCP surface. Dispatch is the engine's `recon`/`web` command path only. |
| 3 | Security | Is authorization cryptographically bound to worker execution? | Medium | Accepted (defense-in-depth): coupling is procedural — the host wrapper takes the engine's `allowed` row and records via `Request::Recon`, then launches the worker. Worker safety does not rest on that coupling: the worker holds no network unless the launcher attaches an authorized range, and `--network=none` is the default, so an unauthorized launch fails closed. A cryptographic authorize→execute token is recorded as a hardening candidate for a later ticket. |
| 4 | Security | Can `web.rs` be used for request smuggling or header/CRLF injection? | High | Resolved: framing headers (`host`/`content-length`/`connection`/`transfer-encoding`) are reserved; header names/values are printable ASCII only with no `:`/space in names, so CRLF cannot be injected; `Connection: close` and `Content-Length` are set by us; methods are an allowlist. |
| 5 | Data exposure | Do the workers leak raw target bytes? | Medium | Resolved: `recon.rs` reports banners only as length + SHA-256; `web.rs` returns bounded lossy UTF-8 plus true length + SHA-256, never unbounded raw bytes. |
| 6 | Data integrity | Is the recon ledger tamper-evident? | Medium | Resolved: each row chains `canonical_json_sha256([prior_tip, record])`; `ReconHistory` recomputes the chain and flips `verified` on any edit. This is tamper **detection** (append-only grant + chain), not prevention — adequate for the attested-record goal. |
| 7 | Correctness | Gated classes once had an `effect_denied` gap; the code has none. | Medium | Resolved: gated classes (`credential_test`, `exploit`) are denied because an ordinary engagement omits the effect, and allowed only when the operator writes the effect class in — one uniform path. The docs that described `effect_denied` were corrected (this record). |
| 8 | Scope | `exploit_attempt` is executable and reaches `web.rs`. | High | Accepted as intended: it dispatches only when the engagement grants the `exploit` effect for an in-scope target (an intrusive-only engagement does not), the request is bounded and stateless, and the lab target is network-contained. The gate is the engagement, exactly as `authorize_offensive` enforces. `credential_probe` has no executor and can never dispatch. |
| 9 | Simplification | Effect classes are labelled in both `policy.rs` (`Role::ceiling`) and `capabilities.rs` (`Operation::effect`). | Low | Accepted: different layers (enforcement vs readiness); both bind to `scorchkit_policy`. Unification is a candidate for a follow-up. |

## Phase 4 — Validate

- Functional scenario: `integrations/project/tests/capabilities.py`, `managed.py`, and
  `worker.py` against a disposable Postgres-backed project with the pinned worker image.
- Observed (2026-12-22, rerun after the component-rename rebase) — **PASS**. The capabilities
  suite confirms: the five offensive ops are present and never in `callable`; effects/gating per
  op; the two-arm proof (granting an offensive op does not make it callable); per-class gaps
  (`missing_engagement`, and `missing_worker_operation` for `credential_probe`); and the
  **engagement-bridge end-to-end** — an engagement granting the capability + effect for an
  in-scope target clears `missing_engagement` through the kernel, after which recon
  (active_safe) and validation (intrusive) are `allowed` (dispatched by the `recon`/`web`
  command, never via `callable`), while an intrusive-only engagement does not authorize exploit.
  `managed.py` (blue regression) and `worker.py` (dispatch regression) both exit 0. Rust
  `cargo build --release` and `cargo clippy -- -D warnings` on the runtime and defense crates
  are clean.
- Validate-phase fix (found by the harness): the host CLI `installer/capabilities.py` rejected
  the red grant names because `--allow` enumerated only `TOOLS`; added the `OFFENSIVE` tuple and
  `choices=[*TOOLS, *OFFENSIVE]` (red names stay out of `TOOLS`, so `require(callable ⊆ TOOLS)`
  and `packaged` still hold). `BF-scorchkit-red-grant-choices-001`.

## Phase 4 — Validate (delivery receipt)

- Delivery gate GREEN. `bash bin/gate.sh --diff` on this worktree: **21 passed, 0 failed, 0
  skipped** (gates 1–23, including coverage, browser e2e, PostgreSQL integration, CLI/MCP
  contracts, and the macOS arm64 offline OMP rehearsal). The gate reported "delivery receipt
  matches current worktree." (Re-sealed 2026-12-23 after the scope-correction doc rewrite; the
  code was unchanged, so the gate re-ran green.)
- Delivery environment provisioned on the dev Mac: Node 24.24.0, ChromeDriver 159 + the
  installed Google Chrome 159 via `SCORCHKIT_BROWSER`, PostgreSQL 16.16 client tools, a
  disposable `postgres:16` server, `OMP_BIN` (real binary path, not the symlink) and
  `OMP_LICENSE`. A canonical `TMPDIR` under /private avoids the macOS /var symlink so the
  team-service and extension-catalog canonicalization checks pass. No gate was weakened,
  skipped, or excluded.

## Phase 5 — Complete

- Docs updated: knowledge register `docs/planning/knowledge/INDEX.md` gained
  `PR-scorchkit-record-matches-code-001`, `BF-scorchkit-macos-delivery-env-001`, and
  `BF-scorchkit-red-grant-choices-001`, all linked to AAR-114.
- AAR submitted: `docs/planning/knowledge/aar/AAR-114-red-roles.md` — status: submitted,
  submitted: 2026-12-23, effectiveness: 3, rewritten to the code with the scope-correction
  banner, What happened / Novel findings / Failures / Prevention rules.
- Archive: performed by `bin/pipeline.sh pass complete` (spec/notes → `pipeline/completed/`,
  ticket → `tickets/closed/`, INDEX queue row removed, ticket set to done). The delivery-gate
  DIFF mode is rerun after archival to produce the worktree-matching receipt the pre-commit hook
  checks.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | The pipeline record described a narrow roles-only increment; the shipped code is the full engine-gated offensive substrate. The Phase 3.5 inspect asserted a false "no dispatch path." | Phase docs were not reconciled against the full worktree diff as the implementation grew through R2–R4/R7. | Rewrote design/implement/inspect/validate and the AAR to the code; re-inspected the dispatch/worker/exploit paths; re-ran the gate green. | `PR-scorchkit-record-matches-code-001` |
