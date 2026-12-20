---
title: TICKET-083-windows-catalog-location
status: done
ticket_number: 083
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/windows-catalog-location.spec.md
---

# Resolve the complete authorized Windows catalog location on recheck

## Summary

Reopen stored Windows approvals using the complete verified file location. Preserve configuration, scope, identity and revocation checks.

## Why

The native job on d73a281 passed 37 of 38 test executables. The CLI policy test succeeded. Ten approval rechecks still reported an unconfigured path or failed before their expected revocation outcome.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When Windows changes the spelling of a parent directory in the approved path, the recheck shall use the same authorized configured file if its canonical location exactly matches. | Run the Windows lifecycle tests on the hosted runner with its own temp paths. Repeat the approval and recheck through a directory prepared by the test. |
| REQ-002 | When a different location shares the name and bytes, the existing approval shall not authorize the copy or change the saved history. | Re-run the existing different-directory denial. Verify direct inspection of the copy is denied before changing configuration. |
| REQ-003 | When an approved catalog is revoked, the application shall apply the existing revocation decision without reporting a successful activation. | Re-run the unchanged revocation and rollback checks, including the complete hosted suite. |

## Scope

- Include The Windows match used only by previously approved local catalogs, regression checks for declared and approved locations, and the guide.
- Exclude Direct inspection aliases, new grants, URL discovery, new network effects, active operations, changes to CI scope, account or distribution changes.

## Locked decisions

- Only explicitly registered paths on the same local drive and with the same file name can be considered for the Windows recheck. Require authorization and complete canonical identity before accepting a candidate. Verify the original configuration, signed content and path again after the read. Comparing the drive prefix separately left a text comparison on every directory component. That assumption failed on the native runner, even though cross-compilation and Unix tests were green.

## Recon

- Verify the already approved file through the original configuration and reject identical bytes under another parent.
- Treat the native job as runtime evidence and the cross-build as a compiler check.
- Test canonical paths derived from the actual filesystem and protect explicit scope.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/windows-catalog-location.spec.md`

## Log

- 2026-12-19: opened.
