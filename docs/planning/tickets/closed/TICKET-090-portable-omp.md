---
title: TICKET-090-portable-omp
status: done
ticket_number: 090
type: feature
created: 2026-12-21
closed: 2026-12-21
intake:
pipeline_spec: docs/planning/pipeline/completed/portable-omp.spec.md
---

# Ship provider-neutral OMP setup and isolate the console dependency

## Summary

Ship the provider setup skill with the project kit, use native OMP with an optional host account and keep the developer console working without a sibling checkout.

## Why

New users need the same setup help as the existing project. The console previously depended on a retired location.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a project is created, the kit shall discover provider setup guidance and six roles without selecting an account or model. | Install a new kit, inspect actual OMP manager and task requests and switch between two local providers. |
| REQ-002 | When an earlier project upgrades, it shall preserve local guidance, modules, observations and previous rollback support. | Test upgrades in both directions using a previous kit and compare operator file digests. |
| REQ-003 | When the Mac operator selects Blackfrost, native OMP shall use the approved existing Keychain entry without copying its value. | Check a live synthetic conversation and actual model selection without logging credentials. |
| REQ-004 | When asked to review a fictional observation, the manager shall receive independent live reviewer responses and recover state across sessions. | Exercise ordinary OMP inside a disposable project in tmux, compare the original citation and confirm both answers. |
| REQ-005 | When asked to write a formatter, a live report author shall produce source that compiles and passes the fixture test. | Inspect the source and run the offline Docker compiler and report through the public CLI. |
| REQ-006 | When developers validate the console, the gate shall require a physical private checkout at the approved revision without any sibling path or symlink. | Exercise missing, wrong, dirty and clean preflight, architecture tests, both gates and independent console inventory checks. |

## Scope

- Include the shipped provider guide, optional Blackfrost example, operator-owned skills, project upgrade compatibility, Mac setup and live acceptance on fictional data. Retain the separately locked developer console and eliminate sibling links.
- Exclude core provider code, secrets in the kit, publication, changes to unrelated applications and all target operations.

## Locked decisions

- No mandatory provider or parent checkout. Retain the existing console and keychain item.

## Recon

- The first kit has a fixed managed layout. Preserve compatibility and treat the new guide as a user-editable starter.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/portable-omp.spec.md`

## Log

- 2026-12-21: opened.
