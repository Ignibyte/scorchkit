---
title: TICKET-081-windows-local-state
status: done
ticket_number: 081
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/windows-local-state.spec.md
---

# Preserve Windows checkout bytes and publish local state with native file semantics

## Summary

Restore the Windows delivery checks for command startup, pinned files, portable review metadata and local state publication.

## Why

The native job on fbb2776 reached all integration executables and reported ten failures. Even --version ran out of stack. Windows checkout affected byte comparisons. Directory sync attempts reported access denied.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When checking out the repository with automatic newline conversion, Git shall keep the committed source, metadata, workflow and asset contents intact. | Compare a scratch checkout against all Git blobs with automatic conversion enabled. |
| REQ-002 | When the Windows CLI starts, the binary shall reserve enough stack to reach version and saved-review commands. | Run the ordinary CLI integration tests and verify the native workflow on push. |
| REQ-003 | When publishing local state, the application shall sync the written bytes, use same-filesystem publication, report errors and preserve integrity verification. | Run the original approval history, rollback and cache fixture checks with the ordinary workspace gate and on native CI. |
| REQ-004 | When displaying a nested manifest relative to a verified root, the review context shall use portable separators and retain rejection of malformed user paths. | Exercise the public context operation, a nested local manifest and invalid declared paths. |

## Scope

- Include Checkout attributes, the Windows executable stack reserve, the representation of detected relative manifest paths and the durability of authorized local writes on Windows.
- Exclude Any new product operation, additional permissions, target activity, private source access, skipped checks, extra installations or public release.

## Locked decisions

- Use platform-specific I/O on Windows, keep Unix directory sync, and leave all input validation, approval rules and test selection in place. An ordinary Windows file handle cannot perform the existing Unix directory operation. The hosted runner must still test the ordinary binary and the original contracts.

## Recon

- Use the Windows job for runtime evidence and cross-compilation to find platform warnings.
- Exercise real platform filesystem semantics and keep all native checks mandatory.
- The unfiltered native suite can expose independent issues after the first failure.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/windows-local-state.spec.md`

## Log

- 2026-12-19: opened.
