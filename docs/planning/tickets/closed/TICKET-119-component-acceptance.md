---
title: TICKET-119-component-acceptance
status: done
ticket_number: 119
type: chore
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-component-acceptance.md
pipeline_spec: docs/planning/pipeline/completed/component-acceptance.spec.md
---

# Verify upgrades and load the new defensive project kit into ScorchKit-Lab

## Summary

Exercise fresh setup, upgrade, restart and rollback with disposable projects. Install the qualified native build in the selected lab only and leave its services healthy.

## Why

A change to executable identity can pass a source build yet break the installed service, an existing launcher or the project storage binding.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a candidate is assembled, ScorchKit shall verify its archive, both binary names, readiness output, backward compatibility and a real fictional worker citation. | Run public installer and project suites on a native disposable project and compare against the earlier kit. |
| REQ-002 | When a project transitions between versions, ScorchKit shall retain history, private identity, original volume, operator files and a tested rollback path. | Rehearse upgrade, restart, rollback and return with unchanged historical records. |
| REQ-003 | When the approved lab is loaded, ScorchKit shall preserve pre-upgrade backups and prior records, prove component readiness, exercise a bounded fictional operation and leave the lab running. | Check live doctor, original record equality, citation and service health after restart. Confirm other projects and their launcher selection remain unchanged. |

## Scope

- Keep the installation local to the requested lab, use only fictional checks and keep all private identifiers and backups outside the repository. No release publication or deployment to other projects.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Locked decisions

- Stage the sealed candidate using the host installer without activation and use a lab-local command.
- Verify restored files, cold storage, the original observation and bindings before accepting the transition.
- Run the worker on a fictional assignment in a disposable project. In the lab check the bundled fixture and original citation without opening a fictional assignment.

## Recon

The previous identity transition exposed a real readback failure. Verify both previous kits and the exact candidate archive. The existing lab has a retained example and no assigned review.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/component-acceptance.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Qualified the extracted candidate, staged the native launcher and verified the existing lab after restart. The original storage, history, operator files and shared launcher stayed intact. See [inspection and validation](../../pipeline/completed/component-acceptance.notes.md).
