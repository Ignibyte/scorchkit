---
aar: AAR-082-portable-approval-checks
ticket: TICKET-082
pipeline: portable-approval-checks
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-082 — Recheck approved catalog paths on Windows and keep policy fixtures portable

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-windows-local-state-001 | Ticket 081 | Native execution found cases invisible to cross-compilation. Preserve the actual Windows integration job. |
| PR-scorchkit-cargo-target-list-001 | Ticket 079 | Run all integration executables and keep the failure status. |
| PR-scorchkit-host-release-001 | Ticket 057 | Verify exact identities and distinguish a matching digest from authorization. |

## What happened

Reverify the configured catalog on a Windows drive and compare its canonical location with the saved approval. Keep direct requests exact. Replaced a Unix-only test executable with the already built CLI and checked all four policy outcomes.

## Novel findings

On Windows, canonicalization added a verbatim drive prefix. When the approved catalog was present, rechecks failed before reaching the signed publisher and revocation checks. The second failure came from a missing provider fixture executable.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Ten catalog tests and one CLI test remained red after startup, file publication and checkout fixes. | GitHub Actions 50578958384 on 2cbc190 |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-portable-approval-checks-001 | Exercise authorization through the original configuration after a canonical path round trip. Test the same signed bytes under a different parent and verify the complete prior history. | A platform spelling change must preserve the original file binding. A matching digest in another location cannot replace that binding. |

## Effectiveness

Both integration groups passed locally, including the revocation and wrong-directory denials. Windows GNU Clippy checked the native branches. Verify the runtime on the Windows job for this push.
