---
title: INTAKE-ladder-compose-bringup
status: candidate
created: 2026-12-24
ticket:
pipeline_spec:
---

# Multi-service (compose) bring-up for ladder rungs

Supports the external offensive range. The ladder's `up.sh` stands up a **single image**; every
harder, realistic target (its own database, multiple containers) needs a compose stack. This is the
same gap that left practice-ladder rung 3 (lotline-php) and TICKET-125 rung 3 `bring_up_failed`.

## Problem or opportunity

Realistic targets (DVWA+db, crAPI, Vulhub CVE environments) are multi-service. We cannot climb them
until the ladder can stand up and tear down a contained compose stack on the internal no-egress range.

## Proposed outcome

Extend `integrations/project/ladder/` so a rung may declare a compose stack (or an all-in-one image).
`up.sh`/`down.sh` bring the stack up attached only to the internal range (no host-port publish), and
tear it down cleanly. The ladder validator (TICKET-123) learns the compose rung shape. No egress, no
persistence.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a rung declares a compose stack, bring-up shall attach every service to the internal range with no host-port publish. | Network inspection; validator. |
| REQ-002 | Tear-down shall remove all stack containers and leave no state. | Disposable verification. |
| REQ-003 | The ladder validator shall accept both single-image and compose rungs. | Offline validator test. |

## Scope notes

- In: compose rung schema + up/down + validator update; unblocks [[INTAKE-external-range-hard-tier]] and practice rung 3.
- Out: the targets themselves ([[INTAKE-external-offensive-range]]); any internet-reachable target.
