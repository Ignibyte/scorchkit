---
title: Preserve Windows checkout bytes and publish local state with native file semantics
pipeline_id: a9a65e7f-8ebe-42f2-a0f5-1522cc58a80f
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-081
ticket_doc: docs/planning/tickets/closed/TICKET-081-windows-local-state.md
aar: docs/planning/knowledge/aar/AAR-081-windows-local-state.md
created: 2026-12-19
---

# Preserve Windows checkout bytes and publish local state with native file semantics — spec

## Intent

Restore the Windows delivery checks for command startup, pinned files, portable review metadata and local state publication.

## Scope

- Include Checkout attributes, the Windows executable stack reserve, the representation of detected relative manifest paths and the durability of authorized local writes on Windows.
- Exclude Any new product operation, additional permissions, target activity, private source access, skipped checks, extra installations or public release.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When checking out the repository with automatic newline conversion, Git shall keep the committed source, metadata, workflow and asset contents intact. | Compare a scratch checkout against all Git blobs with automatic conversion enabled. |
| REQ-002 | When the Windows CLI starts, the binary shall reserve enough stack to reach version and saved-review commands. | Run the ordinary CLI integration tests and verify the native workflow on push. |
| REQ-003 | When publishing local state, the application shall sync the written bytes, use same-filesystem publication, report errors and preserve integrity verification. | Run the original approval history, rollback and cache fixture checks with the ordinary workspace gate and on native CI. |
| REQ-004 | When displaying a nested manifest relative to a verified root, the review context shall use portable separators and retain rejection of malformed user paths. | Exercise the public context operation, a nested local manifest and invalid declared paths. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use platform-specific I/O on Windows, keep Unix directory sync, and leave all input validation, approval rules and test selection in place. | An ordinary Windows file handle cannot perform the existing Unix directory operation. The hosted runner must still test the ordinary binary and the original contracts. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-081-windows-local-state.md`
- AAR: `docs/planning/knowledge/aar/AAR-081-windows-local-state.md`
- Architecture: docs/architecture/workspace.md and docs/architecture/extensions.md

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
