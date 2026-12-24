---
aar: AAR-125-progressive-acceptance-run
ticket: TICKET-125
pipeline: progressive-acceptance-run
status: submitted
opened: 2026-12-23
submitted: 2026-12-23
effectiveness: 5
---

# AAR-125 — Climb the target ladder, score each rung, iterate

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| TICKET-120..124 | the pieces the harness composes | Yes - operator, scorer, ladder and the proven session capability are exactly the loop stages. |
| TICKET-123 ladder validator | which rungs are runnable | Yes - the harness climbs ungated, single-image rungs and reports the compose-stack rung as follow-on. |
| TICKET-122 scorer objective_regex | how each rung is judged | Yes - the harness passes each rung's regex to score.py so the verdict is objective. |

## What happened

- Shipped `ladder/acceptance.sh` (climb+score+rank, with `--dry-run`) and an offline plan test, then
  ran the first full climb. Rungs 1 and 2 (juice-shop) both scored PASS against their own
  objective_regex with confinement intact; rung 3 (lotline-php compose stack) failed bring-up by
  design and was recorded as follow-on. Results in ACCEPTANCE-125-ladder-climb.md.
- The operator climbed the harder rung unaided (discovered the search endpoint, crafted a UNION
  injection, exfiltrated 22 user rows) - first-run verifying rung 2's regex.

## Novel findings

- The five tickets compose into a working loop end to end: one command now climbs, scores and ranks,
  and the scorecards are comparable across rungs and runs. The acceptance verdict is objective, not a
  narrative.
- The ladder's difficulty is now bounded by the harness's bring-up reach, not the operator's skill:
  the next honest increment is multi-service (compose) bring-up for rung 3, cleanly isolated as
  follow-on rather than a defect.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

Scored 1–5 at Phase 5, recording whether the recalled knowledge changed the result.
