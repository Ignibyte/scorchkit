---
title: Preserve unresolved questions when a review session stops — notes
pipeline_id: a7728a2d-08d4-4bb2-b13f-00468051102d
---

# Preserve unresolved questions when a review session stops — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge:
- Operator confirmation:

- The 044 notes use stable identities. The 037 retry rule and 036 ledger require replay safety and explicit gaps. A stop event has no execution authority.
- The operator requested execution of the ordered seven offline review items. This confirms this step within the stated boundaries.

## Phase 2 — Design

- Architecture:
- File manifest:
- Regression test plan:

- Compute a domain-separated snapshot identity over the normalized report before adding session state. Validate bounded stop notices against it. Reject conflicting terminations, deduplicate identical notices and retain outstanding controls and disagreements. Use caller-retained JSON only.
- Files include src/controls.rs, the corresponding review module, tests/cli/controls.rs, tests/fixtures/controls, docs/guide/control-reviews.md and the changelog.
- Replay a stopped document twice through separate CLI invocations. Exercise stale and conflicting parents, interruption, timeout and no notice on process restart.
- The operator requested this design through the ordered plan. Preserve existing CLIs, scanner evidence and policy. No agent, database, network or tool execution in the new reader.

## Phase 3 — Implement

- Files and behavior changed:
- Design deviations:

- Added immutable review snapshots with single, replayable end, interruption or timeout notices. The report preserves disagreements, missing evidence and outstanding outcomes through a stop.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | An ordinary exit might imply all criteria passed. | medium | Without an explicit notice the state remains unfinished. |
| 2 | Security | A stop record might be treated as a command. | high | The reader accepts only a UUID, digest and closed reason vocabulary. It issues no work. |
| 3 | Data integrity | A stale notice might close an edited record. | high | Recompute the exact snapshot before admitting a notice. Reject conflicting events. |
| 4 | Simplicity | Repeated notifications could duplicate a decision. | low | One terminal checkpoint absorbs identical bounded deliveries. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

- Ran `scorchkit review-controls --fixture < tests/fixtures/controls/stopped.json` and replayed with the same notice twice. The expected ended_with_gaps state preserved four outstanding controls and one disputed control. Both outputs were identical. Checked through the public CLI in the isolated guest. Ran just check with 14 passes, zero failures and six fast-mode skips. Validation uses a dedicated guest Cargo cache with upstream metadata verified on every run.

## Phase 5 — Complete

- Docs updated:
- AAR submitted:
- Archive:

- Both copies of the ae213de997be8270a9176a5530322e580ed47a50d44e23068c8c10f5613a09ae pre-archive worktree passed receipt verification.
  DIFF validation passed 20 of 20 gates with 62.98% workspace line coverage.
  All 12 control review scenarios ran. Verified registry metadata and both advisory checks.
- Updated the operator guide and changelog. Submitted AAR-045 and its knowledge entry on 2026-12-16.
- Close through the repository pipeline. Revalidate the archived worktree before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A valid end notice can accompany a missing citation and a disagreement. | An ended conversation cannot establish completed control coverage. | Retain outstanding questions on stop, interruption, timeout and duplicate delivery. | Bind stop notices to a saved snapshot. Deduplicate identical notifications without completing unresolved controls. |
