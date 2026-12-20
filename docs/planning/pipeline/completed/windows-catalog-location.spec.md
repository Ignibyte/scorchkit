---
title: Resolve the complete authorized Windows catalog location on recheck
pipeline_id: 40b36738-7e2a-4596-b486-b0308ceef2e4
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-083
ticket_doc: docs/planning/tickets/closed/TICKET-083-windows-catalog-location.md
aar: docs/planning/knowledge/aar/AAR-083-windows-catalog-location.md
created: 2026-12-19
---

# Resolve the complete authorized Windows catalog location on recheck — spec

## Intent

Reopen stored Windows approvals using the complete verified file location. Preserve configuration, scope, identity and revocation checks.

## Scope

- Include The Windows match used only by previously approved local catalogs, regression checks for declared and approved locations, and the guide.
- Exclude Direct inspection aliases, new grants, URL discovery, new network effects, active operations, changes to CI scope, account or distribution changes.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When Windows changes the spelling of a parent directory in the approved path, the recheck shall use the same authorized configured file if its canonical location exactly matches. | Run the Windows lifecycle tests on the hosted runner with its own temp paths. Repeat the approval and recheck through a directory prepared by the test. |
| REQ-002 | When a different location shares the name and bytes, the existing approval shall not authorize the copy or change the saved history. | Re-run the existing different-directory denial. Verify direct inspection of the copy is denied before changing configuration. |
| REQ-003 | When an approved catalog is revoked, the application shall apply the existing revocation decision without reporting a successful activation. | Re-run the unchanged revocation and rollback checks, including the complete hosted suite. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Only explicitly registered paths on the same local drive and with the same file name can be considered for the Windows recheck. Require authorization and complete canonical identity before accepting a candidate. Verify the original configuration, signed content and path again after the read. | Comparing the drive prefix separately left a text comparison on every directory component. That assumption failed on the native runner, even though cross-compilation and Unix tests were green. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-083-windows-catalog-location.md`
- AAR: `docs/planning/knowledge/aar/AAR-083-windows-catalog-location.md`
- Architecture: docs/architecture/extensions.md, SECURITY.md and crates/scorchkit-config/src/extension.rs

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
