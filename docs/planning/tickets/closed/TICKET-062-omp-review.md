---
title: TICKET-062-omp-review
status: done
ticket_number: 062
type: feature
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/omp-review.spec.md
---

# Deliver the eight OMP milestones for offline review and rehearse in tmux

## Summary

Make OMP the interactive host for saved-evidence panels. Demonstrate the eight approved milestones in one integrated release using real OMP and synthetic inputs.

## Why

The host-neutral panel has no native orchestration or operator interface.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When starting OMP, the host shall verify the qualified release. | Clean install and drift checks |
| REQ-002 | When receiving a decision, the extension shall enforce strict structure and role identity. | Malformed and mismatched responses |
| REQ-003 | When resuming a round, the host shall replay saved replies against the pinned Rust inputs. | Restart and stale state scenarios |
| REQ-004 | When coordinating a panel, OMP shall separate manager, applicable specialists and closer. | Six-session tmux rehearsal |
| REQ-005 | When qualifying provider compatibility, the rehearsal shall use synthetic requests without real credentials. | Metered local simulation and errors |
| REQ-006 | When inspecting a round, the operator shall see progress, usage, failures and formal coverage separately. | OMP dashboard and commands |
| REQ-007 | When evaluating a rehearsal, tests shall compare the review and independent Rust results. | Public integration corpus and existing verification fixtures |
| REQ-008 | When installing the release, an operator shall have repeatable setup and rollback instructions. | Fresh isolated install and gate |

## Scope

- In scope are release pinning, native extension, contracts, Rust replay, six roles, provider simulation, operator UX, evaluation, packaging and tmux.
- Out of scope are real account usage, private data transfer, new scanner behavior and changing prior ticket work.

## Locked decisions

- Use synthetic records and the existing review contracts.

## Recon

- Ticket 061 supplies typed gaps and pinned roles. OMP is absent from PATH. tmux 3.8 is installed.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/omp-review.spec.md`

## Log

- 2026-12-19: opened.
