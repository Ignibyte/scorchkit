---
title: Bind dated independent retests to each part of a declared repair — notes
pipeline_id: 61bb98b4-52ab-40e5-b8f1-bcbc465da7cd
---

# Bind dated independent retests to each part of a declared repair — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. AAR-046 already binds a remediation to the original change and authenticates a separate signer. AAR-052 distinguishes the current outcome from historical counts. Implement a constrained extension without duplicating the case engine.
- The operator requested all seven milestones, including the two-part repair, dated retest and unchanged scope in 3A–3B.

## Phase 2 — Design

- Extend src/controls/remediation.rs with a focused repair module and reuse src/imported.rs for initial JSON identity. Render details in src/cli/controls/html.rs. Keep policy and source binding in core. Retain the existing plan, Event and Stop contracts.
- Add optional bounded repair declarations and scoped retest receipts. Link them to a fresh serialization of the initial review with no events. Bind the issuer to the parent, fix, author, scope, check and time. Keep new data out of older signatures. Add CLI tests and an operator example. No new effects.
- Through review-findings and review-controls compare actual JSON, part claims, unchanged exclusions, timeline order, failed reopen, wrong plan, wrong issuer, tampered receipt and replay in JSON and HTML. Run just check and both full validations.

## Phase 3 — Implement

- Extended the existing signed claim with an optional scoped retest and the saved review with bounded repair declarations. Added src/controls/remediation/repair.rs, exact original JSON reconstruction in src/imported.rs and linked dated results in the private HTML report. Added tests/cli/controls/repairs.rs and the operator example.
- The JSON encoder is shared by the CLI and original-digest check so the terminal newline cannot drift. Dates reuse the repository UTC type. Earlier unscoped claims, signature domains, policy checks and session IDs stay intact. No file access, repairs or signing in the reader.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | A self-check could inflate independent coverage or one part could close the whole case. | high | Count checked parts separately, require a distinct reviewer and verify every declared part before confirming a case. |
| 2 | Security | Removing a part or moving a signature to another part must not work. | high | Sign the normalized full declaration ID, part, time, exact plan, previous head and change. Reject both signed foreign scope and unsigned edits. |
| 3 | Data integrity | A control exclusion, a conflicting receipt or source history could disappear during a retest. | high | Pin the plan, reproduce the original saved JSON, reject backdating and preserve a failed revision through later receipts. |
| 4 | Simplicity | A new signing path would duplicate the existing verifier. | medium | Reuse the same Ed25519 verifier and history chain. Use one serializer for the initial JSON record and digest. |

## Phase 4 — Validate

- Ran the guide commands using review-findings --fixture on tests/fixtures/reviews/daybreak.json and review-controls --fixture --expect-plan on a new two-part declaration derived from remediation.json. The original JSON hash was 5ec96ea37ed2740a92dd3c7fe0404cab4aa9d1fe877045d24c8c51030574b697. An independent Python canonicalizer obtained the same scope ID as the CLI, 4af683369269bddb8315f3ed1e4026bd3a2ae50fe1fd43124b59ec732dd4d190.
- Supplied --issuer-key for a disposable Ed25519 fixture signer and appended five receipts. Author-only, partial, independent, failed and later positive results gave 0, 1, 2, 1 and 1 of two confirmed. Replayed each in a fresh process. Checked private HTML. The failed part stayed open. A foreign revision, narrower declaration and modified original digest failed. The original JSON output bytes, original cases and BUILD exclusion remained identical.
- All three scoped repair scenarios ran via the CLI. The guide and foundation check resolved 350 local references. just check passed 14 with six delivery-only skips. Use the unchanged full gate before archival and again after archival.

## Phase 5 — Complete

- Pre-archive just validate passed all 20 checks with 63.64% line coverage and no skips. Both copies verified the receipt against identical inputs.
- Updated the guide and changelog, submitted AAR-055 and recorded PR-scorchkit-signed-repair-scope-001.
- Archive through the pipeline and rerun just validate against the resulting worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | One whole-case result could not express partial verification. | The prior contract accepted one pass or failure for an entire recorded change. | Add an explicit part list, scoped retests and current outcomes. | Try removing an outstanding part after signing the first receipt. |
