---
title: Define measurable control goals for offline evidence reviews — notes
pipeline_id: 3d128fa8-79d1-48e2-ac38-93818fc39fb5
---

# Define measurable control goals for offline evidence reviews — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Reviewed the ledger, managed inventory, saved findings,
  ticket 037 and 040 notes, and the knowledge register. Retain required coverage
  and bind each criterion to the confirmed scope. Imported checks stay separate.
- Use a fictional policy to exercise four control questions without depending
  on private Lotline artifacts. Model availability does not affect selection.
- Operator requested planning records only. Plan confirmation is pending.

- The 036 coverage rule and 037 and 040 notes require explicit gaps and separate imported claims. Preserve all declared questions, including in the absence of an input.
- The operator requested execution of the ordered seven offline review items. This confirms this step within the stated boundaries.

## Phase 2 — Design

- Architecture:
- File manifest:
- Regression test plan:

- Use review-controls with strict bounded JSON on stdin and a provider-neutral pure evaluator. Bind the plan digest to the normalized context, criterion definitions and exclusions. Require a separate fixture acknowledgement. Reject unknown fields. Keep supplied inventory descriptors out of the plan identity.
- Files include src/controls.rs, src/cli/controls.rs, CLI declarations and dispatch, tests/cli/controls.rs, tests/fixtures/controls, docs/guide/control-reviews.md and README.
- Use public CLI fixtures for canonical ordering, missing fields, duplicate and conflicting controls, exclusions, URL-only input with a loopback sentinel, fixture mismatch and input limits.
- The operator requested this design through the ordered plan. Preserve existing CLIs, scanner evidence and policy. No agent, database, network or tool execution in the new reader.

## Phase 3 — Implement

- Files and behavior changed:
- Design deviations:

- Added the offline review-controls command, scope and requirement types, fixed exclusion vocabulary, plan pin, synthetic release policy, CLI scenarios and guide. No persistent service or change to the existing review readers.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | An excluded question could disappear from a summary. | medium | Keep its reason in the plan and its excluded state in coverage. |
| 2 | Security | A URL might be mistaken for authority or echoed in errors. | high | Accept no target operation. The sentinel observed no connection. Return static diagnostics. |
| 3 | Data integrity | Duplicate controls could replace a requirement. | high | Reject repeats. Bind canonical criteria and exact revision to the plan. |
| 4 | Simplicity | A second policy store would expand the trust boundary. | low | Compile a supplied policy in memory with no project or model configuration. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

- Ran `scorchkit review-controls --fixture < tests/fixtures/controls/plan.json` in the isolated Linux worker. All four questions were unexamined as expected. Reversed the controls with jq and pinned the plan with --expect-plan. The output matched byte for byte. A URL-only document returned missing project context with empty stdout. Initial just check flagged the criterion method. Made it const and reran just check with 14 passes, zero failures and six fast skips. Both checks used an isolated Cargo cache and verified public metadata. No gate changes.

## Phase 5 — Complete

- Docs updated:
- AAR submitted:
- Archive:

- Both copies of the f5d452954872f411837c14f087318dc11ed45ff7ca3c43bf8714376ae99102c6 pre-archive worktree passed receipt verification.
  DIFF validation passed 20 of 20 gates with 62.81% workspace line coverage.
  All 3 control review scenarios ran. Verified registry metadata and both advisory checks.
- Updated the operator guide and changelog. Submitted AAR-041 and its knowledge entry on 2026-12-16.
- Close through the repository pipeline. Revalidate the archived worktree before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | An empty findings page and three valid inventory descriptions leave all four security questions unexamined. | Availability must never define the required policy. | Preview a revision-bound policy and its required evidence before interpreting any saved records. | Bind review obligations before measuring availability. Preserve excluded questions with their reasons. |
