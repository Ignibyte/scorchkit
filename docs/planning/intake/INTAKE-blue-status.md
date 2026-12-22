---
title: INTAKE-blue-status
status: promoted
created: 2026-12-21
ticket: TICKET-109
pipeline_spec: docs/planning/pipeline/completed/blue-status.spec.md
---

# Show changes and export a private evidence report

**B15** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Reporting and privacy maintainer

Depends on [B13](../tickets/closed/TICKET-107-blue-panel.md), [B14](../tickets/closed/TICKET-108-blue-recheck.md).

## Problem or opportunity

A manager needs to explain what changed since the previous session and which decisions remain open without sharing the entire project.

## Proposed outcome

Offer a private terminal view, structured JSON and self-contained HTML over the same authorized projection. Include project and review history, source versus deployment, evidence age, policy, exclusions, unavailable checks, opinions, next owner and closure criteria. Export only a version-bound approved excerpt. Use the existing tmux viewer solely for optional display.

Reuse or review [status.rs](../../../src/controls/status.rs) · [privacy.rs](../../../src/controls/privacy.rs) · [review-status.md](../../../docs/guide/review-status.md) · [view.py](../../../integrations/status/view.py).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator asks what changed, ScorchKit shall show an evidence-linked difference against the chosen previous snapshot. | Compare terminal, JSON and HTML after a redeploy and after a restart. Distinguish empty, unknown, stale and verified outcomes. |
| REQ-002 | When a review stops with gaps, ScorchKit shall show the next owner, reason and required evidence. | Simulate a missing record, refused reading and exhausted budget. Verify each is intelligible without opening logs. |
| REQ-003 | When a shared excerpt is altered, superseded or withdrawn, ScorchKit shall deny that export. | Change the audience, scope or revision and compare both supported display paths for private data. |
| REQ-004 | When the report is viewed in a constrained layout, ScorchKit shall retain readable and equivalent decisions. | Exercise narrow and forced-contrast browser checks with malicious display text and no external loads. |

## Scope notes

Apply disclosure approval per audience and exact revision. No external assets, provider writes, raw inventories, session transcripts or hidden report attachments. Honor withdrawal and retention.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B16](../tickets/closed/TICKET-110-blue-kit.md).
