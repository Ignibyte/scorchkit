---
aar: AAR-081-windows-local-state
ticket: TICKET-081
pipeline: windows-local-state
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-081 — Preserve Windows checkout bytes and publish local state with native file semantics

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-target-inactive-mutation-files-001 | Ticket 023 | Use the Windows job for runtime evidence and cross-compilation to find platform warnings. |
| PR-scorchkit-runner-tools-001 | Ticket 076 | Exercise real platform filesystem semantics and keep all native checks mandatory. |
| PR-scorchkit-cargo-target-list-001 | Ticket 079 | The unfiltered native suite can expose independent issues after the first failure. |

## What happened

Kept LF text at checkout and reserved stack only for the Windows CLI. Converted detected relative names at the record boundary. Preserved declared path validation, synced regular files and platform-specific publication checks.

## Novel findings

The first native run to reach the complete inventory exposed startup failures before CLI parsing, checkout-dependent comparisons and invalid directory-handle assumptions. Windows write-through and metadata checks do not guarantee rename persistence on power loss.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Ten native integration targets failed. Eighty-eight individual failures were in one CLI test target, including the version command. The local Unix run had passed. | GitHub Actions run 50574764118 for fbb2776 |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-windows-local-state-001 | Check a clean checkout against its Git blobs and require native execution of version output, portable record paths and authorized local publication. | A successful build cannot detect a stack overflow before main parses arguments or an invalid operating system handle at runtime. |

## Effectiveness

The unchanged fixture suites and a checkout with automatic conversion verified the portable contracts. Windows GNU Clippy checked the conditional code. Only the native run on the published revision can establish Windows runtime behavior.
