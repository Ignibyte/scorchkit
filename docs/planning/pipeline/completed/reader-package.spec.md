---
title: Install and recover a signed local OMP reader on Apple silicon
pipeline_id: 46cd1e86-9b33-4d56-9c21-d550e274eb2f
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-075
ticket_doc: docs/planning/tickets/closed/TICKET-075-reader-package.md
aar: docs/planning/knowledge/aar/AAR-075-reader-package.md
created: 2026-12-19
---

# Install and recover a signed local OMP reader on Apple silicon — spec

## Intent

Deliver a versioned, independently verifiable Apple silicon candidate that installs and recovers the saved-review host and its six measured roles without a build on the user machine.

## Scope

- Include Native installer, role and runtime inventory, local signature, independent verification, protected state, fresh project, shell discovery, migration, credential setup, staged upgrades, rollback, removal and offline reinstall.
- Exclude Public release, product tag, notarization claims, replacement of unrecognized commands, deletion of review history, live model use, external targets and general command delegation.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator installs a signed bundle on Apple silicon, the installer shall verify a separately supplied signing identity, runtime, six roles, reader and local help before activation. | Exercise the signed production layout and reject changed payloads, signatures, keys and incompatible builds. |
| REQ-002 | When a fresh zsh user opens a new shell, the installed commands shall work without a checkout or compiler and offer a local sample. | Use an isolated home without an inherited application path and verify a login shell and real terminal. |
| REQ-003 | When an operator adopts an existing local chat command, unrelated folders shall retain its behavior and a conflicting installation shall remain untouched. | Test approved adoption, unrecognized commands, project isolation, staged failure and fallback. |
| REQ-004 | When an operator rolls back or uninstalls and reinstalls, original records and prior settings shall remain intact. | Change versions, interrupt preparation, restore the preceding version and compare original bytes and shell state. |
| REQ-005 | When an operator explicitly configures live access, the host shall use a separate private Keychain entry and keep secrets out of files, arguments and diagnostics. | Verify safe rejection and no credential required offline. Check real setup only on the final operator build before activating it. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Bind the entire payload to one signed manifest. Recheck the installed tree before changing the current version. Do not change the user installation during development. | The previously working application and its separate settings must remain usable on failure. Live replies and owner migration require the final qualified build. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-075-reader-package.md`
- AAR: `docs/planning/knowledge/aar/AAR-075-reader-package.md`
- Architecture: docs/architecture/review-evidence.md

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
