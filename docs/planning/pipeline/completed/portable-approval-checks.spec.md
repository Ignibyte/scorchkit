---
title: Recheck approved catalog paths on Windows and keep policy fixtures portable
pipeline_id: feda5c47-1144-4417-b250-2d48a3b03901
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-082
ticket_doc: docs/planning/tickets/closed/TICKET-082-portable-approval-checks.md
aar: docs/planning/knowledge/aar/AAR-082-portable-approval-checks.md
created: 2026-12-19
---

# Recheck approved catalog paths on Windows and keep policy fixtures portable — spec

## Intent

Keep catalog revocation and approval checks effective after Windows canonicalizes a local drive path. Make the existing provider-denial fixture independent of a Unix shell.

## Scope

- Include Reopening an existing approval, exact catalog identity, one operating system independent test executable and negative integration checks.
- Exclude Changing provider execution, permitting user-supplied path aliases, new access, network targets, scanner behavior, private Rustal permissions, relaxed tests or operator environment changes.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a previously approved regular drive path is reopened, the application shall reverify its signature and confirm its exact canonical location before using the catalog. | Exercise successful reopening, rollback, sequence and key revocation on the existing native suite. |
| REQ-002 | When another configured location contains identical bytes, the application shall deny use of that location for the existing approval. | Copy the signed fixture to a different location, switch configuration and check both inspection and attempted activation are denied for the original path. Preserve history. |
| REQ-003 | When the provider fixture is available, the CLI shall still require authorization and report the provider failure when authorized. | Use a repository-built fixture with incompatible arguments. Check the disabled, unavailable, unauthorized and failed cases with no network or installed model. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use only the configured path on approved Windows rechecks, compare its verified canonical path with the stored approval, and keep direct requests bound to the exact configured spelling. | Windows adds a verbatim drive prefix on canonicalization. Reopening an approved file must not mistake that prefix for a change of catalog or allow an unrelated file. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-082-portable-approval-checks.md`
- AAR: `docs/planning/knowledge/aar/AAR-082-portable-approval-checks.md`
- Architecture: docs/architecture/extensions.md and docs/architecture/workspace.md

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
