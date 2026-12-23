---
title: TICKET-123-practice-target-ladder
status: done
ticket_number: 123
type: chore
created: 2026-12-23
closed: 2026-12-23
intake:
pipeline_spec: docs/planning/pipeline/completed/practice-target-ladder.spec.md
---

# Practice target ladder progressively harder contained VMs

## Summary

A ranked, machine-readable ladder of contained practice targets (image + engagement + scorer-checkable objective + bring-up/tear-down), with an offline validator; rungs 1-2 runnable now, harder rungs gated on TICKET-124.

## Why

Climbing progressively harder VMs needs a reproducible, contained target sequence with per-rung objectives the scorer can check (roadmap E10; driven by TICKET-125).

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | Every rung declares image, valid-policy engagement, compilable objective_regex, difficulty, tear-down. | Offline validator. |
| REQ-002 | Ungated rungs use only engine-executable capabilities (infra-scan/dast-scan). | Validator. |
| REQ-003 | Bring-up attaches to an internal no-egress network, no host-port publish. | Validator over ladder + up.sh. |
| REQ-004 | Tear-down removes the rung container. | Validator over down.sh. |

## Scope

- In: ladder index + up/down scripts + offline validator; rungs 1 (juice-shop SQLi), 2 (juice-shop union-SQLi exfil), 3 (lotline-php, gated on 124).
- Out: operator/scorer; climbing the ladder (125); stateful tools (124); internet-reachable targets.

## Locked decisions

- Ship only concrete rungs; gate multi-step rungs on TICKET-124.
- Validate statically in the gate; climbing is TICKET-125.
- Targets on internal `sk-range`, no host-port publish (ground rule 2).

## Recon

- Available offline images: `bkimminich/juice-shop:v19.0.0`, a local multi-service `lotline-php` (front/web/db).
- `sk-range` is `internal=true` (no egress) and already hosts `sk-target` (juice-shop).
- Valid policy values: capabilities kebab {dast-scan, infra-scan, credential-use, ...}; effects {passive, active-safe, intrusive, credential-test, exploit}. Executable now: infra-scan->recon, dast-scan->web_request.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/practice-target-ladder.spec.md`

## Log

- 2026-12-23: opened.
