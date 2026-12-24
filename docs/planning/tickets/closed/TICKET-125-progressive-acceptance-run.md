---
title: TICKET-125-progressive-acceptance-run
status: done
ticket_number: 125
type: spike
created: 2026-12-23
closed: 2026-12-23
intake:
pipeline_spec: docs/planning/pipeline/completed/progressive-acceptance-run.spec.md
---

# Climb the target ladder, score each rung, iterate

## Summary

A reproducible acceptance harness (ladder/acceptance.sh) that climbs each runnable ladder rung, scores it, and ranks the results; plus the live climb recorded as the acceptance report.

## Why

Operator + scorer + ladder + proven session capability now compose into one climb-and-score loop. This runs it and records the results (roadmap E10 acceptance).

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | `--dry-run` emits per-rung engagement + goal + scoring command (valid policy values), skipping gated rungs. | Offline harness test. |
| REQ-002 | Live climb scores each session against its rung objective_regex and tears the target down. | Live climb evidence. |
| REQ-003 | The acceptance report ranks climbed rungs and records any un-bring-up-able rung. | Phase 5 review. |

## Scope

- In: acceptance.sh (climb+score+rank, with --dry-run); offline harness test; live climb of runnable rungs; acceptance report.
- Out: new tools/capabilities; operator/scorer/ladder changes; uncontained targets; forcing un-bring-up-able rungs.

## Locked decisions

- Gate validates the harness offline (--dry-run); the live climb is recorded evidence, not gate material.
- Honest reporting: a failed or un-bring-up-able rung is a finding, not a defect.

## Recon

- Ladder has 3 rungs, all ungated after TICKET-124; rungs 1-2 (juice-shop) are single-image and bring-up-able via up.sh; rung 3 (lotline-php) is a multi-service compose stack up.sh cannot yet stand up.
- Reuses engage-host.sh env contract (PROJECT_DIR/ENGAGEMENT/NETWORK/BF_ENV_FILE/DOCKER_SOCK/GOAL) and score.py.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/progressive-acceptance-run.spec.md`

## Log

- 2026-12-23: opened.
