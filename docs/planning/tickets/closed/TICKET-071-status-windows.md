---
title: TICKET-071-status-windows
status: done
ticket_number: 071
type: feature
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/status-windows.spec.md
---

# Display one approved status in two read-only tmux windows

## Summary

Show one approved review-status screen in two read-only tmux windows. Confirm the screen independently and clear it on detach before asking the operator about a new display.

## Why

A conversational reading can outlive a source or a permission decision. The operator needs to retain approved answers while a missing or detached pane cannot establish an answer.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator supplies approved terminal bytes and the checked tmux digest, the viewer shall display the same screen in both role windows. | Compare captures in a fresh isolated server and confirm both panes have no terminal process. |
| REQ-002 | When the operator detaches, the viewer shall clear both screens and history before it can show the approved view again. | Use a real read-only client. Reattach after explicit confirmation, then withdraw approval and check cleanup. |
| REQ-003 | When one window is missing, the viewer shall preserve the approved display in the remaining window and identify the unavailable window. | Remove each disposable window in turn and compare the surviving display and source. |
| REQ-004 | When the display is invalid, interrupted or unapproved, the viewer shall withhold it and preserve the offline report. | Check invalid pins, untrusted controls, changed records, real terminal interruption and independent CLI replay. |

## Scope

- Include a separate local operator viewer, explicit display and executable pins, a new isolated server, bounded redacted audit events, a public end-to-end rehearsal and documentation.
- Exclude any pre-existing session, agent control, prompt or key forwarding, private evidence ingestion, provider access, model assignments and product work.

## Locked decisions

- Allow only an exact approved terminal projection. Print into two empty panes without an attached program. A read-only client and a new private server ensure the screen cannot issue commands or initiate analysis.

## Recon

- Approve the private version and both renderings. Demand a separately confirmed screen digest.
- Measure the executable against a separate trusted pin. Keep it outside the agent extension.
- Observe the actual client and the independent state, including detach and missing windows.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/status-windows.spec.md`

## Log

- 2026-12-19: opened.
