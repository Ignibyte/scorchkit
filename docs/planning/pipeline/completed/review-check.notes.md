---
title: Preserve unresolved reviews at host shutdown and document defensive replay — notes
pipeline_id: 880a79b0-8520-4539-b4ae-be1ee9e4053a
---

# Preserve unresolved reviews at host shutdown and document defensive replay — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Read the coordinated review, foundation rehearsal and host architecture records. Reuse the public CLI and separate release compatibility from permission and verification.
- The operator requested the defensive lifecycle work, README and end-to-end plan. This ticket covers only local review of saved evidence. A denied assignment stays unresolved.

## Phase 2 — Design

- Exercise the existing Unix CLI host harness with the saved Daybreak example, three synthetic opinions and a denied SESSION row. Assert continuity and rejection of edited history. No new runtime effects, persistence, schemas or model routing.
- Files include tests/cli/controls.rs, justfile, docs/guide/defensive-review.md, README.md, changelog and planning records.
- Run the named integration scenario and a Unix recipe covering the related public CLI tests. Compare the configured local hook with the current contract without changing it. Run just check and both full gates.
- The requested Codex analysis role uses the existing local skills. The OMP fixture stays separate. No approved product input or host entitlement follows from this work.

## Phase 3 — Implement

- Added a Unix review-check recipe and integration coverage for policy denial across child, terminal and duplicate callbacks. Updated the README and defensive test plan. Kept the existing release skills and callback implementation.
- The configured callback predates the current build. Its definitions matched the generated form after accounting for the executable path. Exercised the configured build directly against an isolated temporary registration. Did not edit the host configuration or claim a live host delivered an event.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Invalid receipts and contradictory evidence have different outcomes. | Low | Distinguished rejection from reopening in the plan. |
| 2 | Safety | A synthetic denial might be read as a live response. | Low | Labeled the supplied denial in the README. |
| 3 | Data integrity | Counts alone do not establish identity. | Medium | Compared panel, inputs, remediation, commentary, handoff, coverage, revision and open cases on both callbacks. |
| 4 | Simplicity | The existing reader already enforces the policy. | Low | Used one Cargo invocation and retained the existing callback and skill contracts. |

The first stronger assertion compared the three replies with the empty starting panel. Reply note IDs correctly changed. Compare the complete panel against the three-reply snapshot on both callbacks.

## Phase 4 — Validate

- Ran `just review-check` on Unix. All 60 selected public CLI cases passed, including the denied partial panel, incomplete imports, the repair rehearsal and skill inventory. The other 28 CLI tests run in the full gate.
- Repeated the guide’s two `review-findings --fixture` calls twice. Both outputs matched byte for byte. Two initial cases needed triage. Five saved decisions left one needing context. Local README and plan link paths resolved.
- Compared the three configured callbacks with `review-hook --print-config` and tested the prior pinned callback executable in disposable storage against a new fixture registration. A child left it unfinished. Two Stop notices both produced ended_with_gaps and preserved policy_denied. No real project registration or host settings changed.
- `just check` passed 14 checks, with seven slow checks deferred to `just validate`. Run the full gate with a disposable database before closing and after archival. No live service, product record or target is part of the fixture.

## Phase 5 — Complete

- The first full run passed all 21 checks, zero skips and 63.95% line coverage. The pipeline verified the matching receipt.
- Updated README, the end-to-end plan, changelog and knowledge register. Submitted AAR-065.
- Archive through pass complete and rerun the full gate against the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | The new assertion compared different note IDs. | The empty panel predates opinions. | Pin the partial report before testing callbacks. | PR-scorchkit-review-check-001 |
