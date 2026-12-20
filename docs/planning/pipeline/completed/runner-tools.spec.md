---
title: Verify the Linux secret checker and the Windows fixture directory in CI
pipeline_id: 3df1c52d-aafc-4e1d-8614-87cf4fb54957
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-076
ticket_doc: docs/planning/tickets/closed/TICKET-076-runner-tools.md
aar: docs/planning/knowledge/aar/AAR-076-runner-tools.md
created: 2026-12-19
---

# Verify the Linux secret checker and the Windows fixture directory in CI — spec

## Intent

Complete the runner prerequisites revealed by the native workflow after the initial tool and database corrections.

## Scope

- Include Install a checksummed Gitleaks binary in both existing Linux jobs. Exercise the team test directory check across platforms and address any other evidenced runner prerequisites from this workflow.
- Exclude New product behavior, target operations, broader workflow permissions, exemptions, missing gates and publication.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the dependency and fast jobs prepare Gitleaks, CI shall verify the downloaded bytes and executable version before use. | Verify published release and local digests and use the same source for both jobs. |
| REQ-002 | When the team service test compiles on Windows, the fixture root shall be meaningful there as well as on Unix. | Compile through native Windows CI with warnings denied and retain the Unix permission round trip. |
| REQ-003 | When the release record cites the hosted checks, the reported results shall correspond to the actual commit. | Run the normal local gates and verify the pushed head. Track the native results separately. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Pin the verified archive for the existing Ubuntu x86-64 jobs and check its version. Test the fixture directory on all platforms. | The tool should fail at installation when unavailable. A test should be usable on each supported platform without silencing compiler feedback. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-076-runner-tools.md`
- AAR: `docs/planning/knowledge/aar/AAR-076-runner-tools.md`
- Architecture: docs/architecture/team-service.md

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
