---
title: Report observed component identities and readiness in doctor
pipeline_id: 92aa1285-82b6-4d42-a7af-9e0f107c5da1
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-117
ticket_doc: docs/planning/tickets/closed/TICKET-117-component-doctor.md
aar: docs/planning/knowledge/aar/AAR-117-component-doctor.md
created: 2026-12-22
---

# Report observed component identities and readiness in doctor — spec

## Intent

The launcher can report availability without explaining which service is live, which image is merely present and what remains unknown. Extend the existing doctor JSON without dropping established fields. Include each component's identity, role, platform, availability and the basis for its state. Keep authorization separate from readiness.

## Scope

- Existing JSON readers must continue working. Do not start a measurement or provider session to show status.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator runs doctor on a healthy project, ScorchKit shall distinguish the host launcher, running runtime, original database, verified worker image and report builder. | Compare output with actual project and image identities on the current local Docker engine. |
| REQ-002 | When a component is missing, stopped or different, ScorchKit shall withhold any unsupported readiness claim and preserve existing failure behavior. | Exercise stopped, wrong-image and unavailable fixtures using the public launcher. |
| REQ-003 | When a client executable is detected, ScorchKit shall keep availability, trusted integration, provider verification and assigned permissions distinct. | Check a clean home and a host-equipped home, with no private state in output. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Add a components object to successful doctor replies while keeping all prior keys. | Existing launcher consumers rely on kit, status, enforcement, omp and tmux. |
| 2 | Check Compose identity, image, health and original records mount before reporting readiness. | A matching tag alone does not verify the database that is running. |
| 3 | Report disposable images as verified and distinguish host detection from service authority. | Diagnosis must never launch a job or contact a provider. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-117-component-doctor.md`
- AAR: `docs/planning/knowledge/aar/AAR-117-component-doctor.md`
- See `docs/architecture/project-runtime.md` and the design section in the companion notes.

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
