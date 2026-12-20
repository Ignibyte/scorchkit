---
title: TICKET-082-portable-approval-checks
status: done
ticket_number: 082
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/portable-approval-checks.spec.md
---

# Recheck approved catalog paths on Windows and keep policy fixtures portable

## Summary

Keep catalog revocation and approval checks effective after Windows canonicalizes a local drive path. Make the existing provider-denial fixture independent of a Unix shell.

## Why

Hosted run 50578958384 passed the version, checkout, local file and context checks. The remaining two native groups exposed a configured path mismatch at approval recheck and a nonexistent provider stand-in.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a previously approved regular drive path is reopened, the application shall reverify its signature and confirm its exact canonical location before using the catalog. | Exercise successful reopening, rollback, sequence and key revocation on the existing native suite. |
| REQ-002 | When another configured location contains identical bytes, the application shall deny use of that location for the existing approval. | Copy the signed fixture to a different location, switch configuration and check both inspection and attempted activation are denied for the original path. Preserve history. |
| REQ-003 | When the provider fixture is available, the CLI shall still require authorization and report the provider failure when authorized. | Use a repository-built fixture with incompatible arguments. Check the disabled, unavailable, unauthorized and failed cases with no network or installed model. |

## Scope

- Include Reopening an existing approval, exact catalog identity, one operating system independent test executable and negative integration checks.
- Exclude Changing provider execution, permitting user-supplied path aliases, new access, network targets, scanner behavior, private Rustal permissions, relaxed tests or operator environment changes.

## Locked decisions

- Use only the configured path on approved Windows rechecks, compare its verified canonical path with the stored approval, and keep direct requests bound to the exact configured spelling. Windows adds a verbatim drive prefix on canonicalization. Reopening an approved file must not mistake that prefix for a change of catalog or allow an unrelated file.

## Recon

- Native execution found cases invisible to cross-compilation. Preserve the actual Windows integration job.
- Run all integration executables and keep the failure status.
- Verify exact identities and distinguish a matching digest from authorization.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/portable-approval-checks.spec.md`

## Log

- 2026-12-19: opened.
