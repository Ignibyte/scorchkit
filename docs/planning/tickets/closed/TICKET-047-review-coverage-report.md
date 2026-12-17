---
title: TICKET-047-review-coverage-report
status: done
ticket_number: 047
type: feature
created: 2026-12-16
closed: 2026-12-16
intake: docs/planning/intake/INTAKE-review-coverage-report.md
pipeline_spec: docs/planning/pipeline/completed/review-coverage-report.spec.md
---

# Show decision history and unanswered control questions

## Summary

Produce a private, self-contained report and equivalent JSON. Trace each decision to the policy, input, observation, review and any later verification. Link back from replaced evidence to affected conclusions.

## Why

A single completion percentage hides unanswered questions and mixes workflow progress with product assurance.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When three inventories are complete and a saved findings page is empty, ScorchKit shall show the three counts separately from unresolved security coverage. | Use a synthetic equivalent of the Lotline replay. |
| REQ-002 | When an artifact is superseded, ScorchKit shall identify the prior decisions that depended on its digest. | Replace one of two fixtures and compare both histories. |
| REQ-003 | When a report has contradictory evidence or missing proof, ScorchKit shall show the same gaps in HTML and JSON. | Compare control IDs, results, reasons and citations in both outputs. |
| REQ-004 | When a label contains untrusted markup, ScorchKit shall render it as inert text without loading remote assets. | Open a local fixture and verify zero external requests. |

## Scope

- Exercise the public interface with synthetic records. Keep reports local and preserve raw evidence.
- No live testing, agent dispatch, credential use, provider writes or changes to the reviewed application.

## Locked decisions

Render the same validated snapshot as static HTML or JSON. Keep inventory counts distinct from assurance and retire replaced evidence from current decisions.

## Recon

The prior stop receipt binds exact content, 046 preserves superseding decisions and the managed inventory reader defines the citation formula. The coverage rule requires unknowns to remain explicit. Reuse those contracts.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-coverage-report.spec.md`

## Log

- 2026-12-16: opened.
