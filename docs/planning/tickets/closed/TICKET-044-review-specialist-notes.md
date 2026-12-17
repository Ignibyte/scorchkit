---
title: TICKET-044-review-specialist-notes
status: done
ticket_number: 044
type: feature
created: 2026-12-16
closed: 2026-12-16
intake: docs/planning/intake/INTAKE-review-specialist-notes.md
pipeline_spec: docs/planning/pipeline/completed/review-specialist-notes.spec.md
---

# Separate specialist opinions from verified evidence

## Summary

Retain attributed review notes from inventory, policy and verification specialists. Record the subject, cited digest, author type and rationale. Support existing human or model notes without contacting any provider.

## Why

Independent reviewers may disagree or quote the same source. Their agreement alone cannot verify a control.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a note cites an unknown record, ScorchKit shall return a reference error. | Submit an invented digest. |
| REQ-002 | When two reviewers disagree about one record, ScorchKit shall show both interpretations and the unresolved disagreement. | Reverse the order of two notes and compare the evidence state. |
| REQ-003 | When a model declares a control satisfied, ScorchKit shall leave authoritative coverage unchanged. | Compare the ledger before and after a synthetic model note. |

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Locked decisions

Make citations mandatory and keep interpretations separate from evidence.

## Recon

The previous ticket pins the issuer and reports conflicts per case. The 036 ledger and 040 external review rules forbid using a model note as proof.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-specialist-notes.spec.md`

## Log

- 2026-12-16: opened.
