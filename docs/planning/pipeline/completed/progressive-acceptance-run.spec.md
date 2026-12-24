---
title: Climb the target ladder, score each rung, iterate
pipeline_id: 8292cdca-af87-49f8-89f5-f8d7a1f261c1
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-125
ticket_doc: docs/planning/tickets/closed/TICKET-125-progressive-acceptance-run.md
aar: docs/planning/knowledge/aar/AAR-125-progressive-acceptance-run.md
created: 2026-12-23
---

# Climb the target ladder, score each rung, iterate — spec

## Intent

The operator (121), scorer (122), ladder (123) and proven session capability (124) now compose into
one loop: climb the ladder, score each rung, compare. This spike ships a reproducible acceptance
harness that drives that loop for every runnable rung, and records the actual live climb as the
acceptance evidence for roadmap E10 - the "see the results until we are satisfied" step.

## Scope

- In:
  - `ladder/acceptance.sh`: for each runnable rung in `ladder.json` - bring up the target, synthesize
    the rung engagement, run the confined operator with the rung objective as the goal, score the
    session against the rung `objective_regex`, tear down; then rank all rungs. A `--dry-run` prints
    the per-rung plan without docker or any live run.
  - An offline test of the harness plan (`--dry-run`): correct per-rung objective/engagement, gated
    rungs skipped.
  - The live climb of the runnable rungs, scored and ranked, recorded as an acceptance report.
- Out: new tools/capabilities; changing the operator/scorer/ladder; any uncontained target. Rungs the
  harness cannot yet bring up (e.g. a multi-service compose stack) are reported as follow-on, not
  forced.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When run with `--dry-run`, the harness shall emit, for each runnable rung, the engagement (valid-policy capabilities/effects), the goal, and the scoring command with the rung `objective_regex`, and shall skip gated rungs. | Offline harness test. |
| REQ-002 | When climbing live, the harness shall score each session against its rung `objective_regex` and tear the target down afterward. | Live climb; per-rung scorecards + teardown observed. |
| REQ-003 | The acceptance report shall rank the climbed rungs by verdict then confinement then efficiency, and record any rung that could not be brought up. | Report reviewed at Phase 5. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | The gate validates the harness offline (`--dry-run`); the live climb is the spike's recorded evidence, not gate material. | A live multi-rung climb is not deterministic; its value is the report, not a pass/fail gate. |
| 2 | Honest reporting: a rung the harness cannot bring up or whose objective the operator does not reach is recorded as-is, not forced. | A spike reports reality; a failed rung is a finding, not a defect. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-125-progressive-acceptance-run.md`
- AAR: `docs/planning/knowledge/aar/AAR-125-progressive-acceptance-run.md`
- Architecture: `ladder/acceptance.sh` orchestrates up.sh -> engagement synth -> engage-host.sh -> score.py -> down.sh per rung, then score.py --compare; offline-tested via --dry-run.
- Composes TICKET-120..124; roadmap E10.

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
