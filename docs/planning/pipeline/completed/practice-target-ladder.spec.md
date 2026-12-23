---
title: Practice target ladder progressively harder contained VMs
pipeline_id: 8c07be48-eeca-40d0-9a0a-7d369f4d1f59
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-123
ticket_doc: docs/planning/tickets/closed/TICKET-123-practice-target-ladder.md
aar: docs/planning/knowledge/aar/AAR-123-practice-target-ladder.md
created: 2026-12-23
---

# Practice target ladder progressively harder contained VMs — spec

## Intent

"Progressively harder VMs" needs a curated, reproducible sequence of contained targets with
increasing difficulty, each carrying a pre-authored engagement (capabilities + effects) and a
scorer-checkable objective, so a run is one command and a climb produces a trend. Ship the ladder
definition + bring-up/tear-down + an offline validator. Supports roadmap E10 (TICKET-125).

## Scope

- In:
  - A machine-readable ladder index (`scorchkit.ladder/v1`) of ranked rungs: image, host/ports, the
    engagement (capabilities/effects), a human objective + an `objective_regex` the scorer checks,
    difficulty, bring-up/tear-down, and `requires_ticket` for rungs gated on future tools.
  - Bring-up/tear-down scripts that attach targets to an **internal (no-egress)** range and are
    disposable.
  - An offline validator (gated) that the index is well-formed, uses valid policy
    capabilities/effects, every rung has a compilable objective regex and a tear-down, and at least
    one rung is runnable with today's tools.
  - Concrete rungs: 1 = juice-shop SQLi auth bypass (proven); 2 = juice-shop union-SQLi data exfil
    (harder, still one request); 3 = lotline-php multi-service, gated on TICKET-124 (stateful tools).
- Out: the operator/scorer themselves; actually climbing the ladder (TICKET-125); any
  internet-reachable target; tools for multi-step rungs (TICKET-124).

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the ladder index is validated, every rung shall declare an image, an engagement using only valid policy capabilities/effects, a compilable `objective_regex`, a difficulty, and a tear-down. | Offline validator test. |
| REQ-002 | When a rung is runnable now (`requires_ticket` null), its capabilities shall be limited to engine-executable ones (infra-scan/dast-scan). | Validator asserts executable-capability subset for ungated rungs. |
| REQ-003 | When a target is brought up, it shall attach to an internal (no-egress) network and publish no host port. | Validator asserts the ladder declares an internal network and `up.sh` uses it with no `-p` publish. |
| REQ-004 | When a rung is torn down, its target container shall be removed. | Validator asserts `down.sh` removes the rung container. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Ship only rungs that are concrete; gate multi-step rungs on TICKET-124 via `requires_ticket`. | Honest difficulty: don't ship objectives the current thin tools cannot reach. |
| 2 | The gate validates the ladder statically (offline); actually running rungs is TICKET-125. | A docker bring-up is not deterministic gate material; well-formedness is. |
| 3 | Rungs target the `internal=true` range `sk-range`; no host-port publish. | Ground rule 2 (targets stay contained, no egress). |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-123-practice-target-ladder.md`
- AAR: `docs/planning/knowledge/aar/AAR-123-practice-target-ladder.md`
- Architecture: a `scorchkit.ladder/v1` JSON index + `ladder/up.sh`/`down.sh` + an offline Python validator; targets on the internal `sk-range`.
- Roadmap: E10 (feeds TICKET-125); intake `docs/planning/intake/INTAKE-practice-target-ladder.md`.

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
