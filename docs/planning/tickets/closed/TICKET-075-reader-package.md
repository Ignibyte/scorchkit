---
title: TICKET-075-reader-package
status: done
ticket_number: 075
type: feature
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/reader-package.spec.md
---

# Install and recover a signed local OMP reader on Apple silicon

## Summary

Deliver a versioned, independently verifiable Apple silicon candidate that installs and recovers the saved-review host and its six measured roles without a build on the user machine.

## Why

The operator needs to type omp in an enrolled project. A developer checkout and a chat-only profile are insufficient.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator installs a signed bundle on Apple silicon, the installer shall verify a separately supplied signing identity, runtime, six roles, reader and local help before activation. | Exercise the signed production layout and reject changed payloads, signatures, keys and incompatible builds. |
| REQ-002 | When a fresh zsh user opens a new shell, the installed commands shall work without a checkout or compiler and offer a local sample. | Use an isolated home without an inherited application path and verify a login shell and real terminal. |
| REQ-003 | When an operator adopts an existing local chat command, unrelated folders shall retain its behavior and a conflicting installation shall remain untouched. | Test approved adoption, unrecognized commands, project isolation, staged failure and fallback. |
| REQ-004 | When an operator rolls back or uninstalls and reinstalls, original records and prior settings shall remain intact. | Change versions, interrupt preparation, restore the preceding version and compare original bytes and shell state. |
| REQ-005 | When an operator explicitly configures live access, the host shall use a separate private Keychain entry and keep secrets out of files, arguments and diagnostics. | Verify safe rejection and no credential required offline. Check real setup only on the final operator build before activating it. |

## Scope

- Include Native installer, role and runtime inventory, local signature, independent verification, protected state, fresh project, shell discovery, migration, credential setup, staged upgrades, rollback, removal and offline reinstall.
- Exclude Public release, product tag, notarization claims, replacement of unrecognized commands, deletion of review history, live model use, external targets and general command delegation.

## Locked decisions

- Bind the entire payload to one signed manifest. Recheck the installed tree before changing the current version. Do not change the user installation during development. The previously working application and its separate settings must remain usable on failure. Live replies and owner migration require the final qualified build.

## Recon

- Exercise the installed terminal in separate project locations.
- Check actual role bytes and application identity together.
- Verify the native executable format and architecture.
- Verify the previous release immediately before switching back.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/reader-package.spec.md`

## Log

- 2026-12-19: opened.
