---
title: TICKET-085-release-source-identity
status: done
ticket_number: 085
type: bug
created: 2026-12-20
closed: 2026-12-20
intake:
pipeline_spec: docs/planning/pipeline/completed/release-source-identity.spec.md
---

# Verify the canonical ScorchKit repository in distribution records

## Summary

Align source verification with the canonical Ignibyte/scorchkit repository and keep the reader qualification separate from public release approval.

## Why

The release policy still pinned an obsolete repository spelling. The public assembly command rejected the repository that GitHub identifies as Ignibyte/scorchkit before checking the stage. The schema URL, two verification examples and the host links had the same drift.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the workflow supplies the canonical repository, the verifier shall accept that repository identity subject to all remaining checks. | Exercise the public assembly entry point and the existing local package self-test without publishing. |
| REQ-002 | When the repository or provenance builder differs, the verifier shall reject the supplied identity. | Repeat with the previous project spelling and an unrelated project. Verify the existing test stage refuses a different builder with freshly computed checksums. |
| REQ-003 | When a reader consults the release guide and package metadata, the links and certificate examples shall use the same repository as the verified source. | Check the schema ID, documentation, workflow identity and host package links against the canonical project in the release integration contract. |

## Scope

- Include Repository spelling in verification metadata, host links, guides and public regression contracts. Preserve the past records of earlier builds.
- Exclude Creating a project tag or public artifact, signing credentials, workflow permission changes, accepting additional repositories, target operations, host capabilities or changes to the payload format.

## Locked decisions

- Keep a single exact checked-in repository name. Reference the canonical project in the issuer examples and public metadata. Keep rejecting any different source, including the former spelling. Git origin, CI and the GitHub repository connector agree on the project name and default branch. The qualifier compares the repository supplied by GitHub with the recorded policy exactly.

## Recon

- Keep all release inputs pinned. Correct the source name explicitly and retain exact tool and issuer checks.
- Rehearse a changed identity independently of checksums and target headers.
- Recheck host package identity after editing its metadata. No existing approval is inherited.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/release-source-identity.spec.md`

## Log

- 2026-12-20: opened.
