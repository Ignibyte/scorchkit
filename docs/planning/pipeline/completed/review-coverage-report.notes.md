---
title: Show decision history and unanswered control questions — notes
pipeline_id: 82c9fe57-55c8-453d-9455-611f4f6881c4
---

# Show decision history and unanswered control questions — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge:
- Operator confirmation:

- The prior stop receipt binds exact content, 046 preserves superseding decisions and the managed inventory reader defines the citation formula. The coverage rule requires unknowns to remain explicit. Reuse those contracts.
- The operator requested execution of the ordered seven offline review items. This confirms this step within the stated boundaries.

## Phase 2 — Design

- Architecture:
- File manifest:
- Regression test plan:

- Add bounded citation-checked inventory observations and replacement references to the report. Index prior dependent claims and notes by artifact digest. Use the same serialized result for private HTML with escaped text, embedded styles, no scripts, no external assets and restrictive CSP. No persistent effects or schema breaks for earlier inputs.
- Files include src/controls and its decision adapters, src/cli/controls, shared inventory citation, tests/cli/controls.rs, fixtures, docs/guide/control-reviews.md, README, roadmap and changelog.
- Exercise three inventory counts, empty findings, hidden markup, duplicate and cyclic replacements, unrelated claims and attested conflicts. Read HTML back independently and use isolated Chromium on local fixtures to check narrow and high-contrast rendering, active content and external requests.
- The operator requested this design through the ordered plan. Preserve existing CLIs, scanner evidence and policy. No agent, database, network or tool execution in the new reader.

## Phase 3 — Implement

- Files and behavior changed:
- Design deviations:

- Added static HTML and matching JSON reports for retained evidence, decisions, unresolved questions and independent review history. Shared the managed inventory citation algorithm, kept package counts separate from proof, and linked replaced inputs to checks and notes. Updated examples, the operator guide and roadmap. Inspection found and corrected a cross-build reassessment error before validation.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | A replacement referenced by an excluded build could downgrade a different valid result. | medium | Reproduced through the public CLI. Retain the reference and require an affected verified pass to downgrade current coverage. Added a regression case. |
| 2 | Security | An imported label could become an active document element. | high | Escape visible and embedded data, restrict content sources and verify literal text with Chromium and the HTML parser. |
| 3 | Data integrity | Repeated counts and ambiguous replacement paths would obscure the dependency history. | high | Check citations and require unique count digests and one-to-one links of the same kind. Reject cycles and duplicates. |
| 4 | Simplicity | Independent output calculations could disagree. | low | Render from the same normalized review and compare parsed embedded JSON with the CLI output. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

- Ran `scorchkit review-controls --fixture --output html < tests/fixtures/controls/inventory.json` and pinned JSON and HTML replays with the example issuer and verifier keys. Counts 12, 7 and 2 left four questions open. The saved empty export provided no assurance. Replayed a different-build citation and confirmed the current BUILD pass survived replacement. Matched Mac and guest reports byte for byte. In isolated Chromium a markup label remained literal, with no active element, horizontal overflow, sentinel or external requests at 360 and 1100 pixels in standard and forced colors. A separate Mac build and test initially ran during the guest development check with isolated caches. After correcting the cross-build issue, reran the Mac build, all 17 CLI scenarios and guest checks sequentially. Checked through the public CLI in the isolated guest. Ran just check with 14 passes, zero failures and six fast-mode skips. Validation uses a dedicated guest Cargo cache with upstream metadata verified on every run.

## Phase 5 — Complete

- Docs updated:
- AAR submitted:
- Archive:

- Both copies of the 23d848f8e58eb4dc7e971edeb5b659cb8e2fb7b468dbca2f656f76882c3dd84d pre-archive worktree passed receipt verification.
  DIFF validation passed 20 of 20 gates with 63.14% workspace line coverage.
  All 17 control review scenarios ran. Verified registry metadata and both advisory checks.
- Updated the operator guide and changelog. Submitted AAR-047 and its knowledge entry on 2026-12-16.
- Close through the repository pipeline. Revalidate the archived worktree before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A wrong-build claim still needs a historical link. Superseding its inventory initially downgraded another build's verified pass. | Showing an obsolete signed pass as current or an inventory count as assurance would mislead the reader. | export private HTML or JSON, distinguish inventory counts from proof and trace superseded inputs to affected decisions. | Link every historical citation, but invalidate a current pass only when that decision relied on replaced evidence. |
