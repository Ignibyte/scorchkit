---
title: INTAKE-component-acceptance
status: promoted
created: 2026-12-22
ticket: TICKET-119
pipeline_spec: docs/planning/pipeline/completed/component-acceptance.spec.md
---

# Verify upgrades and load the new defensive project kit into ScorchKit-Lab

**A05** · Project component identity and operating guidance

## Problem or opportunity

A change to executable identity can pass a source build yet break the installed service, an existing launcher or the project storage binding.

## Proposed outcome

Exercise fresh setup, upgrade, restart and rollback with disposable projects. Install the qualified native build in the selected lab only and leave its services healthy.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a candidate is assembled, ScorchKit shall verify its archive, both binary names, readiness output, backward compatibility and a real fictional worker citation. | Run public installer and project suites on a native disposable project and compare against the earlier kit. |
| REQ-002 | When a project transitions between versions, ScorchKit shall retain history, private identity, original volume, operator files and a tested rollback path. | Rehearse upgrade, restart, rollback and return with unchanged historical records. |
| REQ-003 | When the approved lab is loaded, ScorchKit shall preserve pre-upgrade backups and prior records, prove component readiness, exercise a bounded fictional operation and leave the lab running. | Check live doctor, original record equality, citation and service health after restart. Confirm other projects and their launcher selection remain unchanged. |

## Scope notes

Keep the installation local to the requested lab, use only fictional checks and keep all private identifiers and backups outside the repository. No release publication or deployment to other projects.
