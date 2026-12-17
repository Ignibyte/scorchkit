---
title: TICKET-055-repair-scope
status: done
ticket_number: 055
type: feature
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/repair-scope.spec.md
---

# Bind dated independent retests to each part of a declared repair

## Summary

Record a dated repair scope and independently signed part-by-part retests without losing the original saved report or policy exclusions.

## Why

One check can verify a limited property. It cannot establish every part of a larger change. A later failure on the same revision must remain visible.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a repair names multiple parts, the reader shall show separate outcomes and keep the case open until every part has independent evidence. | Exercise one of two parts, an author-only receipt, a full confirmation and a subsequent failure. |
| REQ-002 | When a dated retest is supplied, the reader shall bind it to the immutable original report, pinned plan, change, revision, scope and specific part. | Reproduce the original JSON bytes and exclusions. Reject a changed original digest, incomplete scope, signature reuse, foreign revision and out-of-order time. |
| REQ-003 | When the packet contains only earlier v1 decisions, the reader shall preserve prior signatures and behavior. | Replay the existing worked fixture and Stop cases through the same CLI. |

## Scope

- Implement 3A–3B on authorized synthetic saved records, private reports, documentation and integration scenarios.
- Exclude automatic repair, live scanning, real credentials, real CI attestations, data deletion and advisory decisions.

## Locked decisions

- Use the existing canonical signature, role separation, adverse result and history rules for each part.

## Recon

- No active bulletins. AAR-046 already binds a remediation to the original change and authenticates a separate signer. AAR-052 distinguishes the current outcome from historical counts. Implement a constrained extension without duplicating the case engine.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/repair-scope.spec.md`

## Log

- 2026-12-17: opened.
