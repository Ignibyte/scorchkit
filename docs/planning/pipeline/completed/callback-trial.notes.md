---
title: Observe trusted host callbacks on a synthetic review — notes
pipeline_id: a00b9dcc-5ca7-4bd0-b423-4e9c8eb631db
---

# Observe trusted host callbacks on a synthetic review — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Compare the same review before and after a callback. Distinguish configured, trusted and observed events.
- The operator requested a host lifecycle trial as step 067, including a real child event. Only the synthetic arithmetic exercise runs in the model session.

## Phase 2 — Design

- Inspect exact existing callback definitions. Use fresh host sessions, register only a local fixture, and observe parent and child lifecycles separately. Verify the pinned callback binary and actively trusted paths. No new runtime effect or configuration.
- Files include docs/guide/defensive-review.md and docs/guide/host-callback-trial.md, changelog and planning records.
- Require an observed hook event plus a matching independent replay for each claim. Check the denied row, original controls and two open cases. Run just review-check, just check and both complete gates.

## Phase 3 — Implement

- Observed three installed callbacks in fresh read-only sessions and compared each receipt with independent reader processes. Recorded a guide and linked the results from the defensive plan.
- Host notifications carried distinct turn IDs. Added a public CLI regression in tests/cli/controls.rs to preserve the first child, the parent and later-turn isolation. Production code and trust settings are unchanged.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The terminal replay should retain both flags after a child. | Low | Assert child_observed again following Stop. |
| 2 | Privacy | Digest fields alone do not preclude extra raw turn data. | Medium | Check the receipt bytes for the raw session, turn labels and private message sentinel. |
| 3 | Integrity | The denied role might be read as a host refusal. | Low | Explain that the analyst supplied the gap before the host turn. |
| 4 | Simplicity | Host observation is separate from the portable test. | Info | Reuse the CLI event helper for distinct turns and keep the live check outside the gate. |

## Phase 4 — Validate

- Checked three configured definitions with host discovery and the current generated configuration. All were enabled and trusted. The existing callback executable matched its previously pinned build. No new trust was granted.
- Registered fresh synthetic snapshots with `review-controls --fixture --expect-plan` and `--arm-session`. Used the installed local host with a parent, one arithmetic child and a separate disposable interrupted turn. Observed actual callback completions. Compared independent `--resume-session` reads and stored turn hashes.
- The child completed first and left the parent open. Both ordinary parents ended with gaps. The interrupted turn remained interrupted. Two cases, zero verified controls and the supplied SESSION denial survived each replay.
- An exploratory assertion incorrectly required the child notice to use the parent thread. It belongs to the child. A separate check for a named receiver in the wait item failed because the receiver and state lists were empty. The wait event cannot identify the child. Repeated the trial with explicit comparisons of the child start and completion IDs, callback thread, and separate stored child and parent turn digests. All matched.
- The final `just review-check` run passed 61 tests. The fast gate passed 14 checks with seven slow checks deferred to full validation. Links resolved.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 63.93% line coverage. The transition checked the receipt.
- Updated the host trial, defensive plan and roadmap. Submitted AAR-067.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A check expecting the wait item to identify a particular child failed. | A successful wait alone may omit the child identity. | Match a child callback to its activity and stored turn digest. Inspect parent termination independently. | PR-scorchkit-callback-trial-001 |
