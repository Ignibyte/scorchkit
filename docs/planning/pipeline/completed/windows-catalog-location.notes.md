---
title: Resolve the complete authorized Windows catalog location on recheck — notes
pipeline_id: 40b36738-7e2a-4596-b486-b0308ceef2e4
---

# Resolve the complete authorized Windows catalog location on recheck — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Verify the already approved file through the original configuration and reject identical bytes under another parent. Treat the native job as runtime evidence and the cross-build as a compiler check. Test canonical paths derived from the actual filesystem and protect explicit scope.
- The approved delivery plan requires native Windows coverage. One remaining hosted failure persists despite the lexical drive adjustment. The separate Rustal dependency stays blocked.

## Phase 2 — Design

- Bound resolution to a validated registration list and the existing passive local-state and extension authorization checks. Compare only local drive candidates and canonical identity for approval rechecks. Keep the existing ordinary inspection path and signed envelope verification. No new file content is read for the comparison. Require the verified path to remain equal to the stored location. Preserve the existing lifecycle history.
- Files include src/extension/catalog.rs, tests/extension_catalog.rs, docs/architecture/extensions.md and the roadmap, changelog and planning records.
- Exercise valid and revoked locations, deny byte-identical copies on direct and stored requests, cross-compile the full Windows workspace with warnings denied and require native CI on push. Keep just check, both just validate passes and the final published receipt.

## Phase 3 — Implement

- Replaced the Windows drive-prefix shortcut with a bounded configuration check, same-drive and same-filename filtering, passive authorization and exact canonical resolution. Retained the existing exact direct match and post-read confirmation. Extended public coverage for denied copies and for an unrevoked lookalike registered before the approved catalog.
- Windows cross-compilation flagged a confusing pair of comparisons. Combined the drive and filename into one explicit comparison and reran Clippy with warnings denied. No diagnostic was disabled.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The canonical name is captured when opening the file. The documentation sounded like a later filesystem lookup. | Low | Clarified that the second comparison uses the canonical name captured at open. |
| 2 | Data integrity | The revocation case checked the number of transitions but did not compare each one. | Low | Compare the complete saved history and confirm the original canonical path. Reran both affected public targets. |
| 3 | Security | The drive prefix identifies a drive letter. This does not establish physical storage location. | Info | The guide now names the actual drive letter check. Retain explicit configuration, authorization, identity, signature and revocation requirements. No provider operation or new effect. |
| 4 | Simplicity | Independent review found no further simplification required. | Info | Use the existing bounded configuration validator and a Windows-only drive helper. Keep the ordinary path and other platforms unchanged. |

## Phase 4 — Validate

- Ran cargo test --locked --all-features -p scorchkit --test extension_catalog --test cli_init_contract --no-fail-fast with two same-name signed catalogs. Registered an unchanged copy first, revoked the approved catalog and verified denial. Also changed the only registration to the copy and verified direct and stored requests failed. Repeated cargo clippy --workspace --locked --target x86_64-pc-windows-gnu --all-targets --all-features -- -D warnings.
- All 23 public catalog and 11 CLI cases passed. The two denied operations preserved their complete transition lists and left the active set empty. The configured file path matched the stored canonical path on approval. The Windows cross-compile succeeded with no warnings.
- All 14 fast checks passed. Run both complete delivery checks with PostgreSQL 16, checking the matching receipt at each transition.
- Fast mode defers seven delivery checks. Native resolution must still be observed on hosted Windows. The separate console dependency remains required.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.16% line coverage. The transition checked the receipt.
- Updated the extension contract and recorded the Windows runner observations on the roadmap. Submitted AAR-083.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | The native job still reported that the catalog was not explicitly configured after the drive-prefix adjustment. | Canonicalization may affect more than the prefix. The correct identity remains the verified file at its approved location. | Recheck existing approvals against the complete authorized file location. Prove a same-name, same-content neighbor cannot conceal a revocation or change saved history. | PR-scorchkit-windows-catalog-location-001 |
