---
title: TICKET-050-review-roadmap
status: done
ticket_number: 050
type: docs
created: 2026-12-17
closed: 2026-12-17
intake:
pipeline_spec: docs/planning/pipeline/completed/review-roadmap.spec.md
---

# Finalize the review roadmap and assess external tools

## Summary

Reconcile the shipped review beta, specify the next evidence milestones and publish a source-linked decision for every requested external reference.

## Why

The beta readiness page predates the specialist workflow. The operator requested decisions on external capabilities before extending the roster.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator reads the roadmap, the document shall distinguish delivered workflows, prioritized follow-up and the evidence required to advance. | Compare the roadmap, ticket ledger and published operations. |
| REQ-002 | When readers compare the requested references, the research shall describe the kind of artifact, workflow fit, evidence and limitation of each source. | Reconcile the source checklist with citations and research notes. |
| REQ-003 | When a candidate overlaps an existing capability, the assessment shall explain whether to use a standalone tool, rebuild a principle, defer or decline. | Review the decision matrix and evaluation criteria against current architecture. |
| REQ-004 | When a tool is exercised, the notes shall distinguish the observed result from published claims. | Check recorded version, fixture, outcome and limits or document the reason for deferral. |

## Scope

- In scope are operator documentation, the roadmap, research notes, decision criteria and bounded checks of suitable standalone utilities on synthetic data.
- Exclude changes to the engine, production deployment, provider writes, offensive testing and importing third-party implementation code or prompts.

## Locked decisions

- Keep external tools separate and implement any adopted process independently.

## Recon

- Check beta claims against tickets 040 through 049 and the current host boundary.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-roadmap.spec.md`

## Log

- 2026-12-17: opened.
