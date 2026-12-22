---
title: Verify upgrades and load the new defensive project kit into ScorchKit-Lab
pipeline_id: d8d0fbf2-fb92-42e5-978a-6ad354709005
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-119
ticket_doc: docs/planning/tickets/closed/TICKET-119-component-acceptance.md
aar: docs/planning/knowledge/aar/AAR-119-component-acceptance.md
created: 2026-12-22
---

# Verify upgrades and load the new defensive project kit into ScorchKit-Lab — spec

## Intent

A change to executable identity can pass a source build yet break the installed service, an existing launcher or the project storage binding. Exercise fresh setup, upgrade, restart and rollback with disposable projects. Install the qualified native build in the selected lab only and leave its services healthy.

## Scope

- Keep the installation local to the requested lab, use only fictional checks and keep all private identifiers and backups outside the repository. No release publication or deployment to other projects.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a candidate is assembled, ScorchKit shall verify its archive, both binary names, readiness output, backward compatibility and a real fictional worker citation. | Run public installer and project suites on a native disposable project and compare against the earlier kit. |
| REQ-002 | When a project transitions between versions, ScorchKit shall retain history, private identity, original volume, operator files and a tested rollback path. | Rehearse upgrade, restart, rollback and return with unchanged historical records. |
| REQ-003 | When the approved lab is loaded, ScorchKit shall preserve pre-upgrade backups and prior records, prove component readiness, exercise a bounded fictional operation and leave the lab running. | Check live doctor, original record equality, citation and service health after restart. Confirm other projects and their launcher selection remain unchanged. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Stage the sealed candidate using the host installer without activation and use a lab-local command. | Other projects must retain their launcher and services. |
| 2 | Verify restored files, cold storage, the original observation and bindings before accepting the transition. | An inventory export by itself cannot recover a managed review. |
| 3 | Run the worker on a fictional assignment in a disposable project. In the lab check the bundled fixture and original citation without opening a fictional assignment. | A project-local service check must not pollute retained history or manufacture a release. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-119-component-acceptance.md`
- AAR: `docs/planning/knowledge/aar/AAR-119-component-acceptance.md`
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
