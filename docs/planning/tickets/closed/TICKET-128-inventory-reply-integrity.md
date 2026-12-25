---
title: TICKET-128-inventory-reply-integrity
status: done
ticket_number: 128
type: bug
created: 2026-12-24
closed: 2026-12-24
intake:
pipeline_spec: docs/planning/pipeline/completed/inventory-reply-integrity.spec.md
---

# Validate Blackfrost inventory replies and preserve reader history

## Summary

Validate one streamed answer per inventory request, report provider failures and preserve recognized earlier reader history.

## Why

An offline replay credited a cut-off AUDIT answer after a second choice finished. The next invocation reused that opinion. Changing a recorded model also hid an entire journal.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an inventory stream mixes choices or repeats a finish, the client shall reject the reply before crediting an answer. | Replay through native OMP and check the next CLI status and retry. |
| REQ-002 | When a single complete answer has a usage trailer, the client shall retain its normal outcome. | Exercise the manager and a reviewer with synthetic streams. |
| REQ-003 | When a provider outage, cutoff or model mismatch prevents an answer, the client shall distinguish the failure using bounded local messages. | Compare CLI output across failures, including a private marker in a response. |
| REQ-004 | When a journal contains a recognized earlier DeepSeek model, the reader shall display the original attribution and count its attempts. | Reopen a mixed journal and inspect readings, daily allowance and a fresh preview. |
| REQ-005 | When the reader sees an unrecognized model, it shall keep live history unavailable. | Reopen an unknown-model fixture and check the local report. |
| REQ-006 | When the handoff describes Blackfrost status, it shall present the dated recovery consistently. | Check the handoff for stale outage claims. |
| REQ-007 | When a manager answers a release review, the host shall withhold completion until both selected specialists return for that case. | Exercise missing, partial, unavailable, recovered and cached reviews, plus count-only chat. |
| REQ-008 | When a review is reopened, the host shall show a bounded failure category for unsuccessful assignments. | Inspect CLI status after outage, cutoff, wrong model, budget exhaustion and recovery. |
| REQ-009 | When a synthetic panel spends its last attempt before closing, the dashboard shall explain that closure is blocked by budget. | Rehearse five normal launches and a six-launch refusal with explicit resume. |
| REQ-010 | When the Mac runs offline acceptance, CI and the delivery gate shall require the inventory provider replay. | Inspect both command lists, check the gate contract and run the replay locally. |
| REQ-011 | When a staged client differs from the checkout, the local verifier shall report drift without switching commands. | Compare fresh and outdated installations, then check the real guest prerequisite before any update. |

## Scope

- Validation follow-up covers host completion, saved failure reasons, local inventory staging and verification, synthetic panel feedback and Mac test wiring.
- In scope are the passive inventory host, saved-review reader, offline CLI checks and provider status documentation.
- Exclude scanner and operator code, deployment, live inference, credentials and changes to retained records.

## Locked decisions

- Retain consent, transport limits, model pinning for live calls and separate formal records.

## Recon

- The Python client checked the last finish across all choices. Swift checked all stored models against the current one. Only local fixtures and disposable homes are needed for reproduction.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/inventory-reply-integrity.spec.md`

## Log

- 2026-12-24: opened.
