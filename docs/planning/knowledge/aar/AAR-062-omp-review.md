---
aar: AAR-062-omp-review
ticket: TICKET-062
pipeline: omp-review
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 4
---

# AAR-062 — Deliver the eight OMP milestones for offline review and rehearse in tmux

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-host-migration-001 | AAR-061 and knowledge register | Preserve original scope and identities. |
| PR-scorchkit-host-release-001 | Host readiness | Verify effective role bytes. |

## What happened

Rebuilt the Rust reader and installed a pinned synthetic OMP extension.
Seven distinct sessions across six roles produced three opinions before
restart and four after resume. The closing reviewer returned separately.
An independent Rust replay matched with two open cases and no verified controls.
The [proof](../../../guide/omp-rehearsal.md) records the commands and limits.

## Novel findings

A fresh custom model can cause arithmetic capability probes before a task.
A strict schema failure may lead to another request within the same process.
The interactive extension and no-tools flags also require separate processes.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| Startup | Unspecified reasoning support consumed the request allowance. | First local child run |
| Recovery | A directory lock could outlive the session. | Independent inspection |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-omp-worker-001 | Pin capabilities and check each child output independently. | A parent can succeed after a child fails. |
| PR-scorchkit-omp-journal-001 | Use OS-released locking, named frames and interrupted dispatch tests. | Closed sessions alone cannot establish recovery. |

## Effectiveness

The installed interface passed the local delivery gate including restart, tamper and interruption cases. Results cover one Mac configuration and simulated decisions. Live providers and other OMP platforms remain unqualified.
