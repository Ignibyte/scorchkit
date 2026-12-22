---
title: Compare saved deployment metadata with approved policy
pipeline_id: f136b502-3b9e-440c-a8cc-e1f73503eae0
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-104
ticket_doc: docs/planning/tickets/closed/TICKET-104-blue-configuration.md
aar: docs/planning/knowledge/aar/AAR-104-blue-configuration.md
created: 2026-12-22
---

# Compare saved deployment metadata with approved policy — spec

## Intent

Add a CONFIG role and deterministic comparisons for owner-defined expectations. Use a strict projection of saved header metadata, declared settings, environment, deployment and capture time. Compare approved keys and normalized values with documented handling of case and repeats. Keep policy, declared intent and observed state separate. Start with typed rules and evaluate OPA only if existing rules are insufficient.

## Scope

Use saved, sanitized metadata only. No URL input, live HTTP, cookie or credential values, arbitrary policy programs or evaluation of unknown headers. Keep this supplementary to the four formal controls.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a current record matches its baseline, ScorchKit shall record the exact deployment and policy question satisfied. | Compare a fixed expectation to two synthetic response classes. Close only the class with evidence. |
| REQ-002 | When a required field differs or is missing, ScorchKit shall identify the precise mismatch or unknown state. | Try case variations, ambiguous duplicates, explicit absence and incomplete capture. |
| REQ-003 | When a deployment or policy changes, ScorchKit shall mark dependent comparisons stale. | Replay an otherwise identical record from staging against production and repeat after a policy update. |
| REQ-004 | When intent and observation disagree, ScorchKit shall preserve both citations and the next owner. | Compare a declared setting to conflicting saved metadata without automatically changing the service. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | One typed CONFIG question specifies one supported key, normalized expectation, explicit response class and maximum age. | Approved settings are data. The existing comparison needs no OPA program, network or unknown header evaluator. |
| 2 | Require an exact, accepted project, release, policy, subject, build, deployment and environment. Use the service clock for current evidence and refuse expired capture reliance. | A valid saved record from another environment or class has no bearing on this question. A policy or deployment change invalidates the active release. |
| 3 | Keep optional declared intent and the saved observation on separate pinned documents with independent digests and an explicit next owner. | An incomplete capture, repeated key, absence and conflict have different outcomes. A supplementary comparison cannot satisfy a formal control. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-104-blue-configuration.md`
- AAR: `docs/planning/knowledge/aar/AAR-104-blue-configuration.md`
- [Formal control guide](../../../guide/control-reviews.md), [input lineage](../../../../src/controls/lineage.rs) and [B09](../completed/blue-reports.notes.md).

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
