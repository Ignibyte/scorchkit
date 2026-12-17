---
title: TICKET-046-review-fix-independence
status: done
ticket_number: 046
type: feature
created: 2026-12-16
closed: 2026-12-16
intake: docs/planning/intake/INTAKE-review-fix-independence.md
pipeline_spec: docs/planning/pipeline/completed/review-fix-independence.spec.md
---

# Require independent evidence for remediation decisions

## Summary

Add a separate verification decision for an existing case, changed revision and independently authenticated result. Keep the original provider status and all earlier decisions intact. Require a documented source of trust before accepting independent confirmation.

## Why

A consistent receipt can still lack independent confirmation. The saved finding reader already checks receipt structure.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the change author also supplies the only approval, ScorchKit shall show that independent confirmation is missing. | Use matching reviewer and change-author identities. |
| REQ-002 | When a signed result refers to the wrong revision, ScorchKit shall reject it for that case. | Compare valid and mismatched synthetic attestations. |
| REQ-003 | When a later authenticated result contradicts a pass, ScorchKit shall reopen the decision while retaining both references. | Read back the full history after a failing follow-up. |

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Locked decisions

Verify signed attestations against the exact saved case, plan and parent. Keep independent decisions separate from the provider and the change author.

## Recon

The 040 reader binds events to a change and the 043 verifier pins an external issuer. Reuse both. A supplied passing receipt or an author's own approval does not establish independence.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-fix-independence.spec.md`

## Log

- 2026-12-16: opened.
