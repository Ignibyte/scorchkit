---
title: Check a defensive Daybreak reading against a saved review — notes
pipeline_id: 054fd1a0-233c-4be4-91c3-2da4f58f3aba
---

# Check a defensive Daybreak reading against a saved review — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Name the input, its result and the limits of each observation together. Compare complete source totals before interpreting a reported pass.
- The operator requested a live defensive reading of fictional data as step 066. Use no private inputs or application actions.

## Phase 2 — Design

- Use the installed local reader for the two public examples, a separate ephemeral host for an aggregate-only reading and independent comparison of the result. Do not install an adapter or change the service.
- Files include docs/guide/defensive-review.md and docs/guide/blue-rehearsal.md, changelog and planning records.
- Check the fixture pins, reconciled numbers, active model request, response shape, unsupported claims and byte-for-byte repeatability. Run the focused and full checks.

## Phase 3 — Implement

- Recorded one live model reading of aggregate-only fictional inputs. Linked the new guide from the offline plan. Compared a typed nine-field result with the independent reader.
- No provider code or account settings changed. The CLI emitted no tool call and did not provide server-side attestation. Separate access to protected findings remains unconfirmed.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The event tally could be mistaken for raw model usage. | Low | Point to the exact replayed decision count. |
| 2 | Privacy and scope | A model-free test can still fetch dependencies. | Low | Limit the network claim to no model invocation. |
| 3 | Data integrity | The normalized head alone cannot establish byte identity or provider identity. | Medium | Describe the byte comparison for each report separately and retain the two reference heads. |
| 4 | Simplicity | Account eligibility and the actual turn could be conflated. | Low | Keep the request and access checks separate in one table. |

## Phase 4 — Validate

- Ran the new guide’s two `cargo run --locked --quiet -- review-findings --fixture` commands with `--expect` on daybreak.json and checked.json. Both review heads matched. Repeated raw JSON reports matched their respective copies.
- The CLI catalog listed the requested model. A separate ephemeral GPT-6 Sol turn requested Daybreak Blue and returned one structured message with no tool events. All nine fields matched a calculation from the two case sets. Seven wrong answer variants failed comparison. No protected data was requested.
- The local model discovery result and the protected-records advisory describe different boundaries. Do not infer entitlement from this exercise.
- Links resolved. `just check` passed 14 fast checks. The seven slow checks run with the complete local validation environment, including disposable PostgreSQL.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 63.95% line coverage. The transition checked the receipt.
- Updated the comparison guide, README, defensive plan and roadmap. The new tmux direction is a proposal with operator control. Submitted AAR-066.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Model presence could be read as permission to see protected data. | A model catalog cannot establish access to a particular report. | Record model availability, observed output and data access separately. | PR-scorchkit-blue-rehearsal-001 |
