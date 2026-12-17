---
title: TICKET-042-review-input-coverage
status: done
ticket_number: 042
type: feature
created: 2026-12-16
closed: 2026-12-16
intake: docs/planning/intake/INTAKE-review-input-coverage.md
pipeline_spec: docs/planning/pipeline/completed/review-input-coverage.spec.md
---

# Explain which retained inputs can answer each review question

## Summary

For each required question, display the input type, digest, compatible reader and reason for accepting or declining the supplied record.

## Why

A reviewer needs a reason for each match or gap, including when source is unavailable.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a project has no source but supplies an SPDX file, ScorchKit shall retain the source gap alongside the supported inventory question. | Use an SPDX fixture and check both rows. |
| REQ-002 | When two inputs share a name but have different digests, ScorchKit shall keep their identities separate. | Compare two synthetic lockfiles with the same filename. |
| REQ-003 | When a report has no supported reader, ScorchKit shall return an unsupported-format reason without launching a tool. | Supply an unsupported report naming an installed executable and verify zero launches. |

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Locked decisions

Retain separate source and inventory availability plus a match for each applicable control.

## Recon

The 041 policy result stays stable when inputs change. The managed review catalog identifies formats only, with no tool authority. Match by kind and digest rather than a display name.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-input-coverage.spec.md`

## Log

- 2026-12-16: opened.
