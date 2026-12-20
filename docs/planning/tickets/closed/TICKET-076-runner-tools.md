---
title: TICKET-076-runner-tools
status: done
ticket_number: 076
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/runner-tools.spec.md
---

# Verify the Linux secret checker and the Windows fixture directory in CI

## Summary

Complete the runner prerequisites revealed by the native workflow after the initial tool and database corrections.

## Why

Run 50565497989 passed both database lanes and the Apple silicon test. The next Windows target exposed a Unix-only test variable and the Gitleaks bootstrap URL returned HTTP 404.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the dependency and fast jobs prepare Gitleaks, CI shall verify the downloaded bytes and executable version before use. | Verify published release and local digests and use the same source for both jobs. |
| REQ-002 | When the team service test compiles on Windows, the fixture root shall be meaningful there as well as on Unix. | Compile through native Windows CI with warnings denied and retain the Unix permission round trip. |
| REQ-003 | When the release record cites the hosted checks, the reported results shall correspond to the actual commit. | Run the normal local gates and verify the pushed head. Track the native results separately. |

## Scope

- Include Install a checksummed Gitleaks binary in both existing Linux jobs. Exercise the team test directory check across platforms and address any other evidenced runner prerequisites from this workflow.
- Exclude New product behavior, target operations, broader workflow permissions, exemptions, missing gates and publication.

## Locked decisions

- Pin the verified archive for the existing Ubuntu x86-64 jobs and check its version. Test the fixture directory on all platforms. The tool should fail at installation when unavailable. A test should be usable on each supported platform without silencing compiler feedback.

## Recon

- Check the tool version before starting dependent jobs.
- Keep the native runner for platform behavior.
- Verify the selected target and artifact bytes.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/runner-tools.spec.md`

## Log

- 2026-12-19: opened.
