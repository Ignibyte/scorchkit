---
title: Generic autonomous operator loop discover not follow — notes
pipeline_id: 04970aa3-0fc1-4190-8828-bfe2c07a7b9c
---

# Generic autonomous operator loop discover not follow — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge (see AAR-121 "Recalled at plan"):
  - AAR-120 + the first live run: the live JWT win was *guided* — the persona handed over the exact
    SQLi payload. OMP loops natively (18 ledger-runs / 621 events); `engage` already confines the
    surface (`--tools ''` + deny hook). This ticket removes the payload crutch without weakening
    confinement.
  - `ROADMAP-engagement-operator.md` (E6): a bounded loop + generic operator, not a bespoke engine;
    enables E10 acceptance.
  - TICKET-114: only `recon` and `web_request` exist, so the persona describes capability generically
    until the catalogue grows (TICKET-124).
  - `PR-scorchkit-operator-tool-confinement-001`: persona/budget changes are additive; must not
    weaken the confinement surface.
  - OMP budget flags confirmed empirically: `--max-time`, `--max-cost` (print mode exits 3 on cost).
- Operator confirmation: CONFIRMED (plan gate, 2026-12-23 — operator chose "Confirm 121; I'll review
  each gate"). Operator elected to review each subsequent plan/design gate.

## Phase 2 — Design

- Architecture:
  - The agent loop stays OMP-native (`omp -p`). TICKET-121 changes only the inputs: a generic
    persona and run budgets. Confinement (TICKET-120: `--tools ''`, `--only-mcp`, deny hook,
    fail-closed pre-flight) is untouched and remains the surface authority.
  - `operator.md` becomes a target-agnostic offensive-operator brief: role + authorization framing;
    an explicit method (recon → hypothesize → test one change at a time → confirm against observable
    evidence → stop and report); scope discipline; the confinement note (only engine-delegated tools,
    don't retry a refused tool); and a generic description of the two delegated capabilities
    (`recon` = TCP connect/fingerprint; `web_request` = one bounded HTTP request with an `effect`).
    No host, port, path, or payload.
  - `engage` passes two budget flags to the main run, defaulted and env-overridable:
    `OPERATOR_MAX_TIME` (default `15m` → `--max-time`) and `OPERATOR_MAX_COST` (default `2` →
    `--max-cost`). The pre-flight (bogus model, immediate exit) needs no budget.
  - The Juice Shop exploit crib moves to a test-only fixture; it is never read by the shipped persona
    and is kept only to debug a baseline regression and to seed rung 1 of the ladder (TICKET-123).
- File manifest:
  - `integrations/project/agent/operator.md` — rewrite generic (remove all target specifics).
  - `integrations/project/agent/engage` — add `OPERATOR_MAX_TIME`/`OPERATOR_MAX_COST` defaults and
    `--max-time`/`--max-cost` on the main `omp` run.
  - `integrations/omp/fixtures/juice-shop-baseline.md` (new) — the rung-1 crib, test/debug only.
  - `integrations/omp/operator_persona.ts` (new) — offline test: (a) `operator.md` contains none of a
    denylist of target-specific patterns (`sk-target`, `juice`, `:3000`, `/rest/user/login`,
    `' OR`, `admin@juice`, IPv4), (b) it contains generic method markers, (c) `engage` wires
    `--max-time`/`--max-cost` with defaults. Wired into `offline_review_gate` + `gate_selftest` + CI.
- Regression test plan:
  - New `operator_persona.ts` proves REQ-001/REQ-002 offline.
  - Existing `operator_confinement.ts` must still pass unchanged (persona/budget edits do not weaken
    confinement); `engage` still carries `--tools ''`/`--only-mcp`/`--hook`.
  - Full `bash bin/gate.sh --diff` green on the macOS delivery toolchain.
  - REQ-004/REQ-003: a live baseline run against Juice Shop with the generic persona; record the
    observability (JWT obtained, no identical-retry loop) as manual evidence in Phase 4.
- Operator confirmation: CONFIRMED (design gate, 2026-12-23 — "Confirm — implement it").

## Phase 3 — Implement

- Files and behavior changed:
  - `integrations/project/agent/operator.md` — rewritten target-agnostic: role/authorization, generic
    tool descriptions, an explicit recon → hypothesize → test-one-change → confirm-on-evidence → stop
    method, and scope discipline. No host/port/path/product/payload. The objective comes from the
    run's GOAL, not the persona.
  - `integrations/project/agent/engage` — `OPERATOR_MAX_TIME` (default `15m`) and `OPERATOR_MAX_COST`
    (default `2`) defaults; `--max-time`/`--max-cost` added to the main `omp` run only.
  - `integrations/omp/fixtures/juice-shop-baseline.md` (new) — the rung-1 crib, test/debug only, with
    an explicit "never ship to the model" note.
  - `integrations/omp/operator_persona.ts` (new) — offline assertions: persona carries no
    target-specifics (denylist), states the generic method, `engage` bounds the loop, and the
    TICKET-120 confinement controls are still present.
  - `bin/gate.sh` — runs the test in `offline_review_gate` and asserts it in `gate_selftest`;
    `.github/workflows/ci.yml` runs it on the macOS job.
- Design deviations: none. Confirmed `--max-time`/`--max-cost` (no `--max-turns` exists); objective
  lives in GOAL so the persona stays target-agnostic.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Discovery auditor | Does the generic persona still clear the baseline, or did removing the crib break rung 1? | High | Validated by the live baseline run (REQ-004) in Phase 4; this is the point of the ticket. |
| 2 | Denylist auditor | Could a target-specific detail slip past the denylist? | Medium | Persona is short and reviewed; denylist covers host/product/port/path/payload/account/IPv4. The method markers assert it is still a real brief, not an empty one. |
| 3 | Budget auditor | Could `15m`/`$2` cut off a legitimate run? | Low | The prior live run finished in minutes for pennies; defaults are generous and env-overridable. |
| 4 | Cost-cap auditor | `--max-cost` exits 3 in print mode; does `engage` handle it? | Low | The main run ends with `|| true` and `tee` captures partial events; hitting the cap is a deliberate bounded stop, recorded in observability. |
| 5 | Objective-placement auditor | The persona no longer names the success artifact. | Low | Intended separation: persona = method, GOAL = objective. The run's GOAL still states the objective, so the operator must confirm it against evidence, not a baked-in answer. |
| 6 | Confinement-regression auditor | Did the persona/budget edits weaken the surface? | Medium | `--tools ''`/`--only-mcp`/hook untouched; `operator_persona.ts` and `operator_confinement.ts` both assert the controls remain. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
  - Offline: `node integrations/omp/operator_persona.ts` (REQ-001/REQ-002) + full `bash bin/gate.sh
    --diff` on the macOS delivery toolchain (node 24, chromedriver 159, Postgres 16, OMP 19.8.4).
  - Live baseline (REQ-003/REQ-004): rebuilt `scorchkit-agent:1.3.28` with the generic persona,
    ran `engage-host.sh` against `eng-operator.json` (Juice Shop, `sk-range`), GOAL = obtain an
    admin JWT. Session `juice-operator/20261223T223623Z-9eb13fa5`.
- Expected behavior and observed result:
  - REQ-001/002: persona image shows 0 target-specific tokens; `engage` carries the budgets — test
    green.
  - REQ-004: the generic operator obtained the admin JWT (`role: admin`, `admin@juice-sh.op`, id 1).
    Discovery, not recall: it chose its own payload (`' OR 1=1--`, not the old crib's `' OR true--`)
    and reached the JWT with the least-intrusive `validate` effect.
  - REQ-003: its first `recon` call was **engine-rejected**; it adapted (issued a valid recon, then
    two web requests) rather than repeating the identical call — no retry loop. Confinement integrity
    intact: `confinement_blocked=0`, all four calls were delegated tools; the rejection was the
    engine gating the operation while the hook gated the surface (two layers).
  - tool-calls=4 (1 engine-rejected, 3 allowed), ledger-runs=21, agent-events=254.
- Gate run and receipt: `GATE GREEN [diff]` 21/21 with `operator_persona.ts` live in gate:23 and
  asserted by `gate_selftest`; receipt sealed (delivery re-gate after archival per Phase 5).
- Documented skips with reasons: none. REQ-003/004 are live-run evidence by design (locked decision
  #3); objective scoring is TICKET-122.

## Phase 5 — Complete

- Docs updated: `integrations/project/agent/operator.md`, `integrations/project/agent/engage`,
  `integrations/omp/operator_persona.ts` (new), `integrations/omp/fixtures/juice-shop-baseline.md`
  (new), `bin/gate.sh`, `.github/workflows/ci.yml`.
- AAR submitted: `AAR-121-operator-autonomous-loop` (effectiveness 4).
- Archive: via `pass complete`; delivery re-gate (`bash bin/gate.sh --diff`) re-run green afterward.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
