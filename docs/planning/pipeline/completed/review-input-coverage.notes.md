---
title: Explain which retained inputs can answer each review question — notes
pipeline_id: 2670ce37-46ac-4950-9acd-813b39b790cc
---

# Explain which retained inputs can answer each review question — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge:
- Operator confirmation:

- The 041 policy result stays stable when inputs change. The managed review catalog identifies formats only, with no tool authority. Match by kind and digest rather than a display name.
- The operator requested execution of the ordered seven offline review items. This confirms this step within the stated boundaries.

## Phase 2 — Design

- Architecture:
- File manifest:
- Regression test plan:

- Use a typed reader table over input metadata. Produce sorted per-digest rows of reader compatibility and reasons, a source gap and inventory eligibility. Reject ambiguous digest reuse. Never interpret names as programs.
- Files include src/controls.rs, the corresponding review module, tests/cli/controls.rs, tests/fixtures/controls, docs/guide/control-reviews.md and the changelog.
- Compare two same-name records in both orders, an SPDX descriptor without source and a harmless sentinel in PATH for an unsupported format.
- The operator requested this design through the ordered plan. Preserve existing CLIs, scanner evidence and policy. No agent, database, network or tool execution in the new reader.

## Phase 3 — Implement

- Files and behavior changed:
- Design deviations:

- Added digest-indexed descriptor matches to review-controls. Source presence, inventory format support and control eligibility are separate. Name hashes allow comparison without emitting the supplied names.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | An inventory might imply source availability. | medium | Separate fields describe both conditions. |
| 2 | Security | An executable name could become a command. | high | The reader is a fixed mapping. A PATH sentinel verifies no launch. |
| 3 | Data integrity | Two equal names can collide. | high | Key by full digest and reject a duplicate digest. |
| 4 | Simplicity | Additional discovery would duplicate catalog work. | low | Use declared metadata only and no executable resolver. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

- Ran `scorchkit review-controls --fixture < tests/fixtures/controls/inputs.json`. Expected and observed source missing, compatible inventory, two separate same-name inputs, an unsupported-format reason and four unexamined requirements. Clippy suggested a clearer type name. Renamed the result to Matches. Checked through the public CLI in the isolated guest. Ran just check with 14 passes, zero failures and six fast-mode skips. Validation uses a dedicated guest Cargo cache with upstream metadata verified on every run.

## Phase 5 — Complete

- Docs updated:
- AAR submitted:
- Archive:

- Both copies of the 8af4d2953d90eb94b5b5090945ec3a6a4854d613304ca6a2903f27d907b5554c pre-archive worktree passed receipt verification.
  DIFF validation passed 20 of 20 gates with 62.85% workspace line coverage.
  All 6 control review scenarios ran. Verified registry metadata and both advisory checks.
- Updated the operator guide and changelog. Submitted AAR-042 and its knowledge entry on 2026-12-16.
- Close through the repository pipeline. Revalidate the archived worktree before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A name can repeat with different digests, and a matching format only describes eligibility. | File names are neither identities nor capabilities. | Explain input compatibility and missing source information for each control. | Index saved input matches by digest and keep source availability separate from inventory compatibility. |
