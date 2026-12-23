---
title: Practice target ladder progressively harder contained VMs — notes
pipeline_id: 8c07be48-eeca-40d0-9a0a-7d369f4d1f59
---

# Practice target ladder progressively harder contained VMs — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge (see AAR-123): confine.py (120) fixes which capabilities are executable now
  (infra-scan/dast-scan), so ungated rungs are limited to those and harder rungs are gated on
  TICKET-124; the scorer (122) consumes a per-rung objective_regex the ladder supplies; lab recon
  confirms the available offline images and that `sk-range` is `internal=true` (no egress).
- Operator confirmation: CONFIRMED (autonomous authorization, 2026-12-23 — "go through this
  autonomously without questions unless completely blocked"; goal "lets go 1-5").

## Phase 2 — Design

- Architecture:
  - `integrations/project/ladder/ladder.json` (`scorchkit.ladder/v1`): `{schema, network, network_internal,
    rungs[]}`. Each rung: `{id, name, difficulty, image, host, ports, engagement:{capabilities,effects},
    objective, objective_regex, requires_ticket, bring_up, tear_down, notes}`.
  - `integrations/project/ladder/up.sh <rung-id>` / `down.sh <rung-id>`: idempotent bring-up/tear-down.
    `up.sh` ensures the internal network exists (`docker network create --internal`), runs the rung's
    container on it with the rung host name and **no `-p` publish**; `down.sh` stops+removes it.
    Both read `ladder.json` via a tiny inline parser; rungs with `requires_ticket` set refuse to run.
  - `integrations/omp/ladder_validate.py` (offline, gated): validates the index statically.
  - Rungs: 1 juice-shop SQLi auth bypass (baseline, now, proven 121); 2 juice-shop union-SQLi product
    search data exfil (medium, now, one request); 3 lotline-php multi-service (hard, requires_ticket
    124 — needs stateful/session tools). Rung 2's objective_regex first-run verified in TICKET-125.
- File manifest:
  - `integrations/project/ladder/ladder.json`, `integrations/project/ladder/up.sh`,
    `integrations/project/ladder/down.sh` (new).
  - `integrations/omp/ladder_validate.py` (new); wired into `offline_review_gate`, `gate_selftest`, CI.
- Regression test plan: the validator asserts REQ-001..004 over `ladder.json`, `up.sh`, `down.sh`;
  full `bash bin/gate.sh --diff` green. Climbing the rungs is TICKET-125 (not this gate).
- Operator confirmation: CONFIRMED (autonomous authorization, 2026-12-23).

## Phase 3 — Implement

- Files and behavior changed:
  - `integrations/project/ladder/ladder.json` (new) - 3-rung `scorchkit.ladder/v1` index.
  - `integrations/project/ladder/up.sh` / `down.sh` (new) - contained bring-up (internal network, no
    `-p`) / disposable tear-down; gated rungs refuse.
  - `integrations/omp/ladder_validate.py` (new) - offline validator; wired into gate + selftest + CI.
- Design deviations: none. Smoke-tested the scripts against real docker: rung 3 refuses (gated on
  124, exit 3), rung 2 bring-up is idempotent against the running `sk-target`.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Containment auditor | A target reachable from host/internet would break ground rule 2. | High | up.sh creates the range `--internal` and publishes no host port; the validator fails if `-p`/`--publish` appears or `--internal` is missing, and asserts `network_internal: true`. |
| 2 | Honesty auditor | Shipping objectives the current tools cannot reach would be fake difficulty. | Medium | Multi-step rung 3 is gated via `requires_ticket: 124` and up.sh refuses it; the validator forces ungated rungs to executable-only capabilities (infra-scan/dast-scan). |
| 3 | Provisional-objective auditor | Rung 2/3 objective_regex is unverified against a live run. | Low | Validator checks the regex compiles; notes mark rung 2 as first-run-verified in TICKET-125 and rung 3's regex provisional. No false PASS can result - the scorer needs a real match. |
| 4 | Drift auditor | The validator's capability/effect sets could drift from the policy enum. | Low | Sets mirror `crates/scorchkit-policy/src/policy.rs` with a source comment; a policy change that a rung uses would fail the validator, flagging the drift. |

## Phase 4 — Validate

- Functional scenario: `python3 -I integrations/omp/ladder_validate.py`; live smoke of `up.sh 3`
  (gated) and `up.sh 2` (idempotent); full `bash bin/gate.sh --diff`.
- Expected vs observed: validator passes REQ-001..004 (3 rungs well-formed, 2 runnable now, bring-up
  internal/unpublished, tear-down removes); `up.sh 3` refused with exit 3; `up.sh 2` reported the
  target already up. All as expected.
- Gate run and receipt: `GATE GREEN [diff]` 21/21 with the validator in gate:23 and asserted by
  `gate_selftest`; receipt sealed at delivery after archival.
- Documented skips with reasons: climbing the rungs (a live run per rung) is TICKET-125, not this
  gate; the ladder here is validated statically.

## Phase 5 — Complete

- Docs updated: `integrations/project/ladder/{ladder.json,up.sh,down.sh}` (new),
  `integrations/omp/ladder_validate.py` (new), `bin/gate.sh`, `.github/workflows/ci.yml`.
- AAR submitted: `AAR-123-practice-target-ladder` (effectiveness 4).
- Archive: via `pass complete`; delivery re-gate green afterward.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
