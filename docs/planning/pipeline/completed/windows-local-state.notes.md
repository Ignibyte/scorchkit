---
title: Preserve Windows checkout bytes and publish local state with native file semantics — notes
pipeline_id: a9a65e7f-8ebe-42f2-a0f5-1522cc58a80f
---

# Preserve Windows checkout bytes and publish local state with native file semantics — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Use the Windows job for runtime evidence and cross-compilation to find platform warnings. Exercise real platform filesystem semantics and keep all native checks mandatory. The unfiltered native suite can expose independent issues after the first failure.
- The operator asked for the remaining hosted checks under sections 07 and 08 of the saved-review delivery plan. The private console dependency stays blocked by their decision.

## Phase 2 — Design

- Preserve LF at checkout. Reserve stack only for the Windows CLI at link time. Map relative paths from native inventory to the portable record format after checking containment. Keep user input validation separate. Flush regular-file data on every platform, use write-through and real-directory checks on Windows, and retain Unix parent sync. Preserve create-new, same-filesystem rename and read-back rules. No new capabilities.
- Files include  .gitattributes, build.rs, src/windows_support.rs, src/extension/lifecycle.rs, src/supply_chain/cache.rs, src/mcp/tools.rs, tests/mcp_tools.rs and the developer and storage guides, changelog and planning records.
- Compare every blob against a temporary checkout with Windows conversion. Exercise version output, nested paths, strict declared paths, cache and lifecycle fixtures, cross-target compilation, just check, both delivery gates and the hosted native run.

## Phase 3 — Implement

- Set LF checkouts, reserve stack for the Windows CLI only, keep detected relative manifest names portable and distinguish declared input in the existing context interface. Use write-through manifest, pointer and approval files on Windows, validate the publication directories and keep Unix directory sync. Document the differences and preserve pre-existing checks.
- Windows cross-compilation initially caught a missing documentation backtick. Corrected it and reran with all warnings denied. Windows file and namespace checks carry no claim of power-loss equivalence to Unix parent sync.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The expected staging entry was resolved before its own redirect check. | Medium | Check the selected slot under the verified staging root before writing its manifest. Reuse that verified canonical path. |
| 2 | Data integrity | The cache API still promised directory durability on Windows. | Medium | Describe the file flush, Unix directory sync and Windows rename caveat in the public contract. The two reviewers agreed on both changes. |
| 3 | Security | Review found strict input checks, exclusive file creation, warning settings and mandatory CI intact. | Info | Exercise a nested detected path and reject both declared backslashes and parent traversal. Preserve all approval and digest checks. |
| 4 | Simplicity | Consider enabling directory sync on every non-Windows target. | Low | Kept explicit Unix and Windows branches because src/lib.rs rejects every other target. Avoid unsupported-platform claims. |

## Phase 4 — Validate

- Checked the public CLI version, the existing release and quality contracts, the approval and provider cache fixtures and the application_context tests through cargo test --locked -p scorchkit --all-features. Compared a temporary git -c core.autocrlf=true checkout-index --all to its 1,422 indexed blobs, including the logo and the new attributes and build script.
- The CLI printed scorchkit 3.0.0. All compared files matched byte for byte. The four context checks passed, including portable nested metadata and invalid declared paths. The four other integration targets reported 22, 16, 4 and 6 passes. Rechecked the Windows GNU cross-compile after review with Clippy, all features, all targets and -D warnings.
- Formatting, git diff --check, local cross-compilation and all 14 fast checks passed. Run just validate with PostgreSQL 16 and verify the matching receipt at the next transition.
- Fast mode reserves seven checks for delivery. Windows cross-compilation does not establish native runtime success. Inspect the hosted Windows job after pushing. No access change to the private console dependency.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.15% line coverage. The transition checked the receipt.
- Documented file sync and directory checks separately for Unix and Windows and clarified recovery after pointer replacement. Recorded the two outstanding release requirements on the roadmap. Submitted AAR-081.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Ten native integration targets failed. Eighty-eight individual failures were in one CLI test target, including the version command. The local Unix run had passed. | A successful build cannot detect a stack overflow before main parses arguments or an invalid operating system handle at runtime. | Check a clean checkout against its Git blobs and require native execution of version output, portable record paths and authorized local publication. | PR-scorchkit-windows-local-state-001 |
