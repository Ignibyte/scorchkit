---
title: TICKET-066-blue-rehearsal
status: done
ticket_number: 066
type: docs
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/blue-rehearsal.spec.md
---

# Check a defensive Daybreak reading against a saved review

## Summary

Compare an opt-in, text-only Daybreak reading of two fictional saved reviews with the independent CLI result.

## Why

A model catalog entry, a completed model response and access to protected records are independent observations.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the rehearsal is recorded, the guide shall distinguish account discovery, the requested model and observed output. | Compare the separate advisory and model catalog with a completed request or a documented failure. |
| REQ-002 | When an analyst repeats the saved example, the record shall identify the exact source totals, decisions, open cases and verification limits. | Compare both original CLI reports and their replays with the bounded answer. |
| REQ-003 | When an answer conflicts with the reader, the example shall keep the original record authoritative. | Check deliberately changed summaries against the reference and compare the original bytes again. |

## Scope

- Include a synthetic before and after comparison, dated observations, repeatable checks and explicit limits.
- Exclude live project data, formal approvals, model routing, target operations and changes to runtime configuration.

## Locked decisions

- Keep the model outside the offline reader. The CLI owns evidence and replay.

## Recon

- Name the input, its result and the limits of each observation together.
- Compare complete source totals before interpreting a reported pass.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-rehearsal.spec.md`

## Log

- 2026-12-19: opened.
