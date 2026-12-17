---
title: Separate specialist opinions from verified evidence — notes
pipeline_id: 33f695b9-159d-4963-9c2f-f5155e9d6b07
---

# Separate specialist opinions from verified evidence — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge:
- Operator confirmation:

- The previous ticket pins the issuer and reports conflicts per case. The 036 ledger and 040 external review rules forbid using a model note as proof.
- The operator requested execution of the ordered seven offline review items. This confirms this step within the stated boundaries.

## Phase 2 — Design

- Architecture:
- File manifest:
- Regression test plan:

- Index notes by digest within the review plan. Group disagreements by control and artifact digest. Keep human and model origin and hashed author attribution. Bound and redact the rationale. Use no external provider.
- Files include src/controls.rs, the corresponding review module, tests/cli/controls.rs, tests/fixtures/controls, docs/guide/control-reviews.md and the changelog.
- Exercise unknown references, changed plans, conflicting interpretations in both orders, redaction and unchanged coverage through the public command.
- The operator requested this design through the ordered plan. Preserve existing CLIs, scanner evidence and policy. No agent, database, network or tool execution in the new reader.

## Phase 3 — Implement

- Files and behavior changed:
- Design deviations:

- Added independent human and model commentary, citation validation and disagreement groups. The CLI preserves coverage and the plan when notes change.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | Difference of opinion can get hidden by a later note. | medium | Sort by note digest and preserve all distinct views. |
| 2 | Security | Free text might contain credentials. | high | Keep input bounded, use the existing text redactor, reject controls and avoid echoing invalid notes. |
| 3 | Data integrity | A note may describe another artifact or revision. | high | Check the plan, declared question and exact input digest together. |
| 4 | Simplicity | Attribution might become an extra vote on verification. | low | Collect notes after evaluation in a separate structure without write access to decisions. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

- Ran `scorchkit review-controls --fixture < tests/fixtures/controls/opinions.json` and reversed the notes with jq. Expected and observed identical reports with two notes, one BUILD disagreement and no verified controls. Checked through the public CLI in the isolated guest. Ran just check with 14 passes, zero failures and six fast-mode skips. Validation uses a dedicated guest Cargo cache with upstream metadata verified on every run.

## Phase 5 — Complete

- Docs updated:
- AAR submitted:
- Archive:

- Both copies of the 5ecbbe032faf54b4876be51d521fb8ffd31db6ac91cbb285910f8b1639477c10 pre-archive worktree passed receipt verification.
  DIFF validation passed 20 of 20 gates with 62.95% workspace line coverage.
  All 10 control review scenarios ran. Verified registry metadata and both advisory checks.
- Updated the operator guide and changelog. Submitted AAR-044 and its knowledge entry on 2026-12-16.
- Close through the repository pipeline. Revalidate the archived worktree before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Two opposite opinions about a shared inventory can coexist with an unexamined control. | A reviewer opinion cannot change the outcome of an authenticated check. | Preserve attributed review notes and expose disagreements separately from proof. | Group disagreements by control and exact evidence digest. Do not let commentary alter control decisions. |
