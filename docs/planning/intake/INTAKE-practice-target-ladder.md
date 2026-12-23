---
title: INTAKE-practice-target-ladder
status: candidate
created: 2026-12-23
ticket:
pipeline_spec:
---

# Practice-target ladder (progressively harder contained VMs)

Supports roadmap **E10 — End-to-end acceptance**. Depends on the contained range already in use
(`sk-range`, `sk-target`).

## Problem or opportunity

We have one practice target (Juice Shop) and one class of vuln (SQLi auth bypass). "Progressively
harder" needs a curated, reproducible sequence of contained targets of increasing difficulty, each
with a pre-authored engagement (target + delegated capabilities + effects) so a run is one command.
All targets stay on the no-egress internal range and are disposable.

## Proposed outcome

A documented, scripted ladder of practice targets (rung 1 = current Juice Shop baseline; higher rungs
add authentication, multi-step exploitation, multiple services, chained vulns, less-obvious entry
points), each with its engagement JSON and a one-line bring-up/tear-down. Each rung names the
capability/tool it is meant to exercise and the success objective, so the operator loop and scorer
can be run against it unchanged.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When bringing up a rung, ScorchKit shall attach the target only to the no-egress internal range and shall expose a matching engagement JSON. | Network inspection shows no egress; engagement validates. |
| REQ-002 | Each rung shall declare its intended capability/effect and a checkable success objective. | Ladder doc review; objective is scorer-checkable. |
| REQ-003 | When a rung is torn down, no target state shall persist. | Disposable-container verification. |

## Scope notes

- In: 3–5 ranked targets, their engagements, bring-up/tear-down scripts, a ladder index mapping rung → capability → objective.
- Out: the operator/scorer themselves ([[INTAKE-operator-autonomous-loop]], [[INTAKE-engagement-scoring-harness]]); any internet-reachable target.
