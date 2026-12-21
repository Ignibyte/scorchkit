---
title: Ship provider-neutral OMP setup and isolate the console dependency
pipeline_id: 7878a47c-45cb-4e0f-95cb-0aa7f4b6641b
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-090
ticket_doc: docs/planning/tickets/closed/TICKET-090-portable-omp.md
aar: docs/planning/knowledge/aar/AAR-090-portable-omp.md
created: 2026-12-21
---

# Ship provider-neutral OMP setup and isolate the console dependency — spec

## Intent

Ship the provider setup skill with the project kit, use native OMP with an optional host account and keep the developer console working without a sibling checkout.

## Scope

- Include the shipped provider guide, optional Blackfrost example, operator-owned skills, project upgrade compatibility, Mac setup and live acceptance on fictional data. Retain the separately locked developer console and eliminate sibling links.
- Exclude core provider code, secrets in the kit, publication, changes to unrelated applications and all target operations.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a project is created, the kit shall discover provider setup guidance and six roles without selecting an account or model. | Install a new kit, inspect actual OMP manager and task requests and switch between two local providers. |
| REQ-002 | When an earlier project upgrades, it shall preserve local guidance, modules, observations and previous rollback support. | Test upgrades in both directions using a previous kit and compare operator file digests. |
| REQ-003 | When the Mac operator selects Blackfrost, native OMP shall use the approved existing Keychain entry without copying its value. | Check a live synthetic conversation and actual model selection without logging credentials. |
| REQ-004 | When asked to review a fictional observation, the manager shall receive independent live reviewer responses and recover state across sessions. | Exercise ordinary OMP inside a disposable project in tmux, compare the original citation and confirm both answers. |
| REQ-005 | When asked to write a formatter, a live report author shall produce source that compiles and passes the fixture test. | Inspect the source and run the offline Docker compiler and report through the public CLI. |
| REQ-006 | When developers validate the console, the gate shall require a physical private checkout at the approved revision without any sibling path or symlink. | Exercise missing, wrong, dirty and clean preflight, architecture tests, both gates and independent console inventory checks. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep provider choices in native OMP. | The operator can switch models independently. |
| 2 | Preserve the pinned console and both lockfiles. | Existing inventories retain their identity. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-090-portable-omp.md`
- AAR: `docs/planning/knowledge/aar/AAR-090-portable-omp.md`
- Architecture in docs/architecture/workspace.md and docs/architecture/rustal-console.md.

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
