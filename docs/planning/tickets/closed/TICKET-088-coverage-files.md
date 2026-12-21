---
title: TICKET-088-coverage-files
status: done
ticket_number: 088
type: chore
created: 2026-12-20
closed: 2026-12-20
intake:
pipeline_spec: docs/planning/pipeline/completed/coverage-files.spec.md
---

# Keep generated coverage files out of the checkout and document local outputs

## Summary

Keep freshly generated default LLVM profiles out of the repository root after coverage and document what can be cleaned without losing saved work.

## Why

The operator found empty profile files and could not tell which outputs belonged to the installed application.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When local coverage leaves a new default LLVM raw profile in the workspace root, the coverage command shall retain it under Cargo's target directory. | Run delivery coverage with an external target and compare the checkout before and after. |
| REQ-002 | When profiles already exist, the command shall leave those files, symlinks and unrelated paths untouched. | Compare a pre-existing sentinel and a link across a coverage run. |
| REQ-003 | When coverage exits unsuccessfully, the command shall report failure. | Exercise an unattainable coverage threshold without changing the baked floor. |
| REQ-004 | When an operator reviews the cleanup guide, it shall distinguish generated output from installation, rollback and evidence records. | Compare paths with the deployed review and verify the enrolled record after cleanup. |

## Scope

- In scope are local generated artifacts, coverage housekeeping and operator documentation.
- Exclude changes to runtime capabilities, worker environments, evidence, gate thresholds and test selection.

## Locked decisions

- Preserve existing files and move only new compiler profiles to disposable build storage. Keep previous reports and recovery packages.

## Recon

- The checkout had 483 raw profiles including 112 empty files. The ignored target tree contained both generated builds and local evidence. Git ignore rules alone do not clean either.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/coverage-files.spec.md`

## Log

- 2026-12-20: opened.
