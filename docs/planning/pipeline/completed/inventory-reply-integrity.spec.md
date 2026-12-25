---
title: Validate Blackfrost inventory replies and preserve reader history
pipeline_id: 404d7ccf-22b5-485e-96a5-6e75c9ffa789
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-128
ticket_doc: docs/planning/tickets/closed/TICKET-128-inventory-reply-integrity.md
aar: docs/planning/knowledge/aar/AAR-128-inventory-reply-integrity.md
created: 2026-12-24
---

# Validate Blackfrost inventory replies and preserve reader history — spec

## Intent

Keep incomplete replies out of inventory opinions and allow historical model attribution without changing live model selection. The review reproduced mixed completion, generic failure reporting and history incompatibility.

## Scope

- Validation follow-up covers host completion, saved failure reasons, local inventory staging and verification, synthetic panel feedback and Mac test wiring.
- In scope are the passive inventory host, saved-review reader, offline CLI checks and provider status documentation.
- Exclude scanner and operator code, deployment, live inference, credentials and changes to retained records.

## Acceptance criteria (EARS)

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

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep response handling in the existing host adapters. | The formal review and evidence have separate owners. |
| 2 | Retain exact live model and history checks. | An older attribution cannot authorize a new send. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-128-inventory-reply-integrity.md`
- AAR: `docs/planning/knowledge/aar/AAR-128-inventory-reply-integrity.md`
- Architecture documented in `docs/architecture/review-evidence.md` and the two host sections of `SECURITY.md`.

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
