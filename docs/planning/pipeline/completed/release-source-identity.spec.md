---
title: Verify the canonical ScorchKit repository in distribution records
pipeline_id: 77b4d00b-132b-4f1b-91d4-5ecc7baabcf0
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-085
ticket_doc: docs/planning/tickets/closed/TICKET-085-release-source-identity.md
aar: docs/planning/knowledge/aar/AAR-085-release-source-identity.md
created: 2026-12-20
---

# Verify the canonical ScorchKit repository in distribution records — spec

## Intent

Align source verification with the canonical Ignibyte/scorchkit repository and keep the reader qualification separate from public release approval.

## Scope

- Include Repository spelling in verification metadata, host links, guides and public regression contracts. Preserve the past records of earlier builds.
- Exclude Creating a project tag or public artifact, signing credentials, workflow permission changes, accepting additional repositories, target operations, host capabilities or changes to the payload format.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the workflow supplies the canonical repository, the verifier shall accept that repository identity subject to all remaining checks. | Exercise the public assembly entry point and the existing local package self-test without publishing. |
| REQ-002 | When the repository or provenance builder differs, the verifier shall reject the supplied identity. | Repeat with the previous project spelling and an unrelated project. Verify the existing test stage refuses a different builder with freshly computed checksums. |
| REQ-003 | When a reader consults the release guide and package metadata, the links and certificate examples shall use the same repository as the verified source. | Check the schema ID, documentation, workflow identity and host package links against the canonical project in the release integration contract. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep a single exact checked-in repository name. Reference the canonical project in the issuer examples and public metadata. Keep rejecting any different source, including the former spelling. | Git origin, CI and the GitHub repository connector agree on the project name and default branch. The qualifier compares the repository supplied by GitHub with the recorded policy exactly. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-085-release-source-identity.md`
- AAR: `docs/planning/knowledge/aar/AAR-085-release-source-identity.md`
- Architecture: docs/guide/releases.md, docs/architecture/host-readiness.md, SECURITY.md, release/policy.json, .github/workflows/release.yml and bin/release.sh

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
