---
aar: AAR-123-practice-target-ladder
ticket: TICKET-123
pipeline: practice-target-ladder
status: submitted
opened: 2026-12-23
submitted: 2026-12-23
effectiveness: 4
---

# AAR-123 — Practice target ladder progressively harder contained VMs

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| TICKET-120 confine.py map | which capabilities are executable | Yes - only infra-scan/dast-scan have workers, so ungated rungs are limited to those; harder rungs are gated on TICKET-124. |
| TICKET-122 scorer | objective_regex per rung | Yes - the ladder supplies the exact regex the scorer uses, closing the loop the scorer left open. |
| Lab recon (docker) | available images + sk-range internal=true | Yes - grounds the ladder in targets that actually exist offline and a confirmed no-egress range. |

## What happened

- Added a `scorchkit.ladder/v1` index of three ranked rungs (juice-shop SQLi auth bypass; juice-shop
  UNION-SQLi exfil; lotline-php multi-service), contained bring-up/tear-down scripts, and an offline
  validator wired into the gate.
- Rungs 1-2 are runnable with today's tools; rung 3 is gated on TICKET-124 (stateful web) and its
  bring-up refuses. up.sh enforces containment structurally (internal range, no host-port publish).
- Smoke-tested the scripts against real docker (gated refusal + idempotent bring-up).

## Novel findings

- The ladder made the tool dependency concrete: harder rungs need capabilities that have no engine
  executor yet, so the ladder *is* the backlog driver for TICKET-124 - difficulty is bounded by the
  vetted tool surface, exactly as ground rule 4 intends.
- Containment is cheaper to prove than to describe: `--internal` + no `-p`, asserted by the validator,
  is a two-line structural guarantee rather than a policy note.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

Scored 1–5 at Phase 5, recording whether the recalled knowledge changed the result.
