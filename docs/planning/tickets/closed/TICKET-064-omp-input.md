---
title: TICKET-064-omp-input
status: done
ticket_number: 064
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/omp-input.spec.md
---

# Keep ordinary text local in the OMP review panel

## Summary

Show local command guidance when an operator enters ordinary text in the synthetic OMP panel.

## Why

A plain status question triggered five retries and a confusing EPERM message.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator enters ordinary text, the panel shall handle it locally and show command guidance without starting provider retries. | Send ordinary text in the installed tmux session and inspect the response. |
| REQ-002 | When an operator enters a review command afterward, the panel shall still support doctor, a round and replay. | Continue the public tmux suite through restart, close and independent comparison. |

## Scope

- In scope are the input handler, real tmux regression, operator guide and ticket records.
- No network policy changes, chat provider, credential access or model fallback.

## Locked decisions

- Keep the interactive process offline.

## Recon

- Reproduced the same failure in a new window running the prior release.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/omp-input.spec.md`

## Log

- 2026-12-19: opened.
