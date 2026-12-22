---
title: TICKET-109-blue-status
status: done
ticket_number: 109
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-status.md
pipeline_spec: docs/planning/pipeline/completed/blue-status.spec.md
---

# Show changes and export a private evidence report

## Summary

Offer a private terminal view, structured JSON and self-contained HTML over the same authorized projection. Include project and review history, source versus deployment, evidence age, policy, exclusions, unavailable checks, opinions, next owner and closure criteria. Export only a version-bound approved excerpt. Use the existing tmux viewer solely for optional display.

## Why

A manager needs to explain what changed since the previous session and which decisions remain open without sharing the entire project.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator asks what changed, ScorchKit shall show an evidence-linked difference against the chosen previous snapshot. | Compare terminal, JSON and HTML after a redeploy and after a restart. Distinguish empty, unknown, stale and verified outcomes. |
| REQ-002 | When a review stops with gaps, ScorchKit shall show the next owner, reason and required evidence. | Simulate a missing record, refused reading and exhausted budget. Verify each is intelligible without opening logs. |
| REQ-003 | When a shared excerpt is altered, superseded or withdrawn, ScorchKit shall deny that export. | Change the audience, scope or revision and compare both supported display paths for private data. |
| REQ-004 | When the report is viewed in a constrained layout, ScorchKit shall retain readable and equivalent decisions. | Exercise narrow and forced-contrast browser checks with malicious display text and no external loads. |

## Scope

Apply disclosure approval per audience and exact revision. No external assets, provider writes, raw inventories, session transcripts or hidden report attachments. Honor withdrawal and retention.

## Locked decisions

- Project authenticated evidence once in Rust and render that selection to bounded JSON, terminal and static HTML. Include prior manager authority only for the same project and subject.
- Bind a single closed-vocabulary question excerpt to the operator, exact review, release, audience digest, expiry and all three displays. Record explicit consent and irreversible withdrawal locally.
- Use stdout for private display and approved excerpts. Keep the existing tmux tool optional and offline.

## Recon

Read the saved status and retention projections, private preview and display flow, status windows, report architecture, B14 current reliance and B13 panel. The offline reader replays a single controls envelope. A managed report must use service state and the same release and assignment checks. Keep the earlier CLI and screen contract intact.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-status.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Compared a fictional redeployment and same-release plans. Exercised private and approved displays, expiry, withdrawal and changed-scope refusals. See [inspection and validation](../../pipeline/completed/blue-status.notes.md).
