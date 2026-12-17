---
title: Evaluate saved control tests against the declared policy — notes
pipeline_id: a9d803cb-8a49-48b1-aacf-b201e63a3a76
---

# Evaluate saved control tests against the declared policy — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge:
- Operator confirmation:

- The digest-indexed records from 042 identify candidate evidence only. The 040 external claim rule requires an independent trust anchor. Preserve the 041 plan ID for existing documents.
- The operator requested execution of the ordered seven offline review items. This confirms this step within the stated boundaries.

## Phase 2 — Design

- Architecture:
- File manifest:
- Regression test plan:

- Extend the offline input with typed saved control checks bound to the plan, report digest, cases and build. Check an Ed25519 signature with the existing ring dependency and a public key supplied separately. Keep invalid or missing proof visibly distinct from failure, mismatch and conflict. No credential access.
- Files include src/controls.rs, src/controls/evidence.rs, CLI options and dispatch, tests/cli/controls.rs, tests/fixtures/controls, the guide and changelog.
- Check missing denied decision, failed logout, untrusted and skipped checks, wrong builds, missing inventory, conflicting outcomes and a signed synthetic example through review-controls.
- The operator requested this design through the ordered plan. Preserve existing CLIs, scanner evidence and policy. No agent, database, network or tool execution in the new reader.

## Phase 3 — Implement

- Files and behavior changed:
- Design deviations:

- Added typed external cases, independent issuer key verification and deterministic per-control conclusions. Existing plans retain their identity unless release metadata is added.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | A passed suite can contain a failed check. | medium | Evaluate typed cases before trusting a summary. Missing and skipped expectations remain explicit. |
| 2 | Security | A report could nominate its own trusted issuer. | high | Read the public trust anchor only as an operator argument. Record its fingerprint. |
| 3 | Data integrity | Evidence might describe another release. | high | Bind each claim to the plan and release digest. Preserve reasons for exclusion. |
| 4 | Simplicity | Independent checks could be merged to hide a gap. | low | Require one complete passing set and retain contradictions. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

- Ran `scorchkit review-controls --fixture --issuer-key "$(cat tests/fixtures/controls/issuer.pub)" < tests/fixtures/controls/cases.json` with and without the issuer option. Expected and observed three verified passes and one reported failure with the key. Omitting the key kept the failure and replaced each passing result with unverified. Checked through the public CLI in the isolated guest. Ran just check with 14 passes, zero failures and six fast-mode skips. Validation uses a dedicated guest Cargo cache with upstream metadata verified on every run. The initial integration fixture tried to assign a fifth array element before appending it. Corrected the setup to append the contradictory receipt and reran the full development gate.

## Phase 5 — Complete

- Docs updated:
- AAR submitted:
- Archive:

- Both copies of the c31b2cf0b3bb7a54f950791d4cdf6c064f5c87a694b12f9b62840726a7b0ca7c pre-archive worktree passed receipt verification.
  DIFF validation passed 20 of 20 gates with 62.93% workspace line coverage.
  All 8 control review scenarios ran. Verified registry metadata and both advisory checks.
- Updated the operator guide and changelog. Submitted AAR-043 and its knowledge entry on 2026-12-16.
- Close through the repository pipeline. Revalidate the archived worktree before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A passing suite in the synthetic record contained a failing sign-out case. | A self-declared issuer or passing summary can conceal incomplete evidence. | Evaluate signed control records, missing cases, mismatched builds and disagreements. | Verify complete case sets against an independently pinned issuer and exact plan before accepting a reported pass. |
