---
title: Recheck approved catalog paths on Windows and keep policy fixtures portable — notes
pipeline_id: feda5c47-1144-4417-b250-2d48a3b03901
---

# Recheck approved catalog paths on Windows and keep policy fixtures portable — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Native execution found cases invisible to cross-compilation. Preserve the actual Windows integration job. Run all integration executables and keep the failure status. Verify exact identities and distinguish a matching digest from authorization.
- The operator requested hosted release repairs under the approved saved-review plan. Only the two remaining native failures in the Windows job are addressed here.

## Phase 2 — Design

- Use a recheck function only for a previously validated approval. Map a Windows verbatim local drive prefix back to an equivalent configured drive path only if all components match. Use the original configuration for normal verification. Require exact equality of the verified canonical file and the stored path. Do not change direct requests, authorization, offline absence, signature validation or the set of files accessed. Use the built CLI as a failing executable in the denial fixture.
- Files include src/extension/catalog.rs, src/extension/lifecycle.rs, tests/extension_catalog.rs, tests/cli_init_contract.rs, docs/architecture/extensions.md and the roadmap, changelog and planning records.
- Use the public catalog lifecycle to check an unauthorized location with identical bytes and a revocation, exercise the four CLI states, run all-target Windows cross-compilation, just check and both delivery checks. Confirm the hosted job on the published revision.

## Phase 3 — Implement

- Recheck a saved catalog against the original Windows drive spelling, then compare its freshly verified canonical location against the approval. Direct requests keep the existing exact configuration filter. Added a public denial for identical bytes in another file. Run the existing CLI fallback scenario against the CLI executable from Cargo, which does not accept model arguments.
- No change to available providers, invocation, signature checks, configured permissions, offline absence or the set of enabled tests.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The new path choice is confined to a stored approval. The CLI stand-in must be available on every platform. | Info | Used the Cargo-supplied executable and preserved the four expected provider outcomes. Both complete integration targets passed locally. |
| 2 | Data integrity | A transition count alone does not prove the denied operation left the previous history intact. | Low | Compare the whole transition list after denial and use the same filename in another directory to exercise parent identity. |
| 3 | Security | The matching drive form must not grant an additional input path or discard a revocation. | Info | Only the configured path is opened for the Windows spelling case. Keep the original verification and require the returned canonical path to equal the stored approval. Replayed the revocation and wrong-directory denials. |
| 4 | Simplicity | No additional changes recommended by independent review. | Info | Use native path components and limit the extra comparison to Windows drive prefixes. No new dependencies or process implementation. |

## Phase 4 — Validate

- Ran cargo test --locked --all-features -p scorchkit --test extension_catalog --test cli_init_contract --no-fail-fast. Used an approved fixture, a copy with identical signed bytes in another directory and the built CLI in place of a shell. Cross-compiled all targets with cargo clippy --workspace --locked --target x86_64-pc-windows-gnu --all-targets --all-features -- -D warnings.
- All 23 catalog tests and 11 CLI checks passed on macOS. The copied catalog could neither authorize the old location nor change stored transitions. The CLI reported disabled and unavailable states, denied missing engagement and reported provider failure with the synthetic policy. Windows GNU Clippy passed.
- All 14 fast checks passed. Run just validate against an isolated PostgreSQL 16 service, then verify the worktree receipt at the next transition.
- Fast mode defers seven delivery checks. Inspect the actual Windows hosted run after push. The separate private console dependency remains required.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.16% line coverage. The transition checked the receipt.
- Updated the catalog guide and roadmap with the platform behavior and the observed prior result. Submitted AAR-082.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Ten catalog tests and one CLI test remained red after startup, file publication and checkout fixes. | A platform spelling change must preserve the original file binding. A matching digest in another location cannot replace that binding. | Exercise authorization through the original configuration after a canonical path round trip. Test the same signed bytes under a different parent and verify the complete prior history. | PR-scorchkit-portable-approval-checks-001 |
