---
title: Climb the target ladder, score each rung, iterate — notes
pipeline_id: 8292cdca-af87-49f8-89f5-f8d7a1f261c1
---

# Climb the target ladder, score each rung, iterate — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge (see AAR-125): the harness composes TICKET-120..124 - the confined operator, the
  scorer (objective_regex per rung), the ladder (which rungs are runnable; rung 3 is a compose stack
  up.sh cannot yet stand up), and the proven header-carried session capability; it reuses the
  engage-host.sh env contract and score.py.
- Operator confirmation: CONFIRMED (autonomous authorization, 2026-12-23 - "go through this
  autonomously without questions unless completely blocked"; goal "lets go 1-5").

## Phase 2 — Design

- Architecture:
  - `integrations/project/ladder/acceptance.sh [--dry-run] [rung-id ...]` reads `ladder.json`. For each
    selected rung (default: all): if `requires_ticket` set -> skip (note). Else build a plan:
    engagement `{name: eng-rung<id>, enabled, allow:[host], capabilities, effects, target:host}`,
    GOAL = rung `objective`, score command = `score.py <session> --objective-regex <rung regex>`.
  - `--dry-run`: print the plan per rung as JSON lines (`{rung, action, engagement, goal,
    objective_regex, bring_up, tear_down}`) and the gated skips; NO docker, NO engage, NO network.
  - Live (no --dry-run): per rung -> `up.sh <id>`; write the engagement JSON into `$PROJECT_DIR`;
    `engage-host.sh` with GOAL; find newest session under the engagement; `score.py` with the rung
    regex -> append the scorecard; `down.sh <id>`. Finally `score.py --compare` over the sessions and
    write the ranking. Requires the engage-host env (PROJECT_DIR/NETWORK/BF_ENV_FILE/DOCKER_SOCK).
  - A rung whose image is not a single pullable image (e.g. the lotline-php compose stack) fails
    bring-up; the harness records it as `bring_up_failed` and continues - honest, not forced.
  - Scoreboard/report written under `$PROJECT_DIR/.scorchkit/acceptance/` (lab runtime artifact), and
    the human acceptance report committed at `docs/planning/knowledge/acceptance/ACCEPTANCE-125-ladder-climb.md`.
- File manifest: `integrations/project/ladder/acceptance.sh` (new);
  `integrations/omp/acceptance_harness.py` (new, offline --dry-run test; wired into gate + selftest +
  CI); `docs/planning/knowledge/acceptance/ACCEPTANCE-125-ladder-climb.md` (new, the live results).
- Regression test plan: offline harness test asserts REQ-001 over `--dry-run` (per-rung plan + gated
  skip). Live climb (REQ-002) + report (REQ-003) recorded as evidence. Full `bash bin/gate.sh --diff`.
- Operator confirmation: CONFIRMED (autonomous authorization, 2026-12-23).

## Phase 3 — Implement

- Files and behavior changed:
  - `integrations/project/ladder/acceptance.sh` (new) - climb+score+rank harness with `--dry-run`;
    bash-3.2 safe (no mapfile), shellcheck clean.
  - `integrations/omp/acceptance_harness.py` (new) - offline `--dry-run` plan test; wired into gate +
    selftest + CI.
  - `docs/planning/knowledge/acceptance/ACCEPTANCE-125-ladder-climb.md` (new) - the live climb results.
- Design deviations: none. Live climb executed as the validation evidence.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Containment auditor | The harness tears down and re-creates the standing target. | Low | By design (disposable targets); the lab's standing `sk-target` was restored via `up.sh 1` after the climb. All targets stayed on the internal range. |
| 2 | Honesty auditor | Does the harness hide a rung it cannot climb? | Medium | No - rung 3 bring-up failed and was recorded as `bring_up_failed`; the report files it as follow-on, not a pass. |
| 3 | Objective-rigor auditor | Are the rung verdicts objective? | Medium | Yes - each session was scored against its rung `objective_regex` (regex method), not the heuristic: rung 1 `role: admin`, rung 2 `@juice-sh.op`. |
| 4 | Portability auditor | The gate host is macOS bash 3.2. | Low | Fixed: replaced `mapfile` with a read loop; `bash -n` + shellcheck clean; offline test runs under the gate. |
| 5 | Capability-creep auditor | Does the harness add capability? | Low | No - it only orchestrates existing tools (up/down, engage-host, score); no new executor, no scope change. |

## Phase 4 — Validate

- Functional scenario: offline `python3 -I integrations/omp/acceptance_harness.py`; live climb
  `acceptance.sh 1 2 3` against the contained lab; full `bash bin/gate.sh --diff`.
- Expected vs observed: offline test PASS (3 rungs planned, 0 gated). Live climb: rung 1 PASS
  (`role: admin`, confinement clean, engine rejected=2), rung 2 PASS (UNION SQLi, 22-row exfil,
  `@juice-sh.op`, confinement clean) - first-run verifying rung 2's regex; rung 3 `bring_up_failed`
  (compose stack) recorded. Ranking: rung 2 then rung 1. Results in ACCEPTANCE-125-ladder-climb.md.
- Gate run and receipt: `GATE GREEN [diff]` 21/21 with the harness test in gate:23 + asserted by
  selftest; receipt sealed at delivery after archival.
- Documented skips with reasons: rung-3 live climb skipped - target not bring-up-able by the single-
  image harness (filed as follow-on in the acceptance report).

## Phase 5 — Complete

- Docs updated: `integrations/project/ladder/acceptance.sh` (new),
  `integrations/omp/acceptance_harness.py` (new),
  `docs/planning/knowledge/acceptance/ACCEPTANCE-125-ladder-climb.md` (new), `bin/gate.sh`,
  `.github/workflows/ci.yml`.
- AAR submitted: `AAR-125-progressive-acceptance-run` (effectiveness 5).
- Archive: via `pass complete`; delivery re-gate green afterward.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
