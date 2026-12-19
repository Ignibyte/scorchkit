---
title: Pin a private saved review to its own product and revision — notes
pipeline_id: 28d4259e-a778-4407-904d-305dcfb0bd4d
---

# Pin a private saved review to its own product and revision — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Retain sensitive context outside the project and keep the original input bytes private. Preserve the original source format and pins when replaying historical records.
- The operator requested completion of the remaining defensive work. Use only the retained PHP review context for this step. No source or application actions.

## Phase 2 — Design

- Verify a local manifest, compare the scope across its retained representations and recheck the accepted plan with the current CLI. Store a new owner-private record beside the prior review. One local document has no target authority.
- Files include docs/guide/private-baseline.md and docs/guide/defensive-review.md, changelog and planning records.
- Review a changed revision against the original pin and re-read the original. Use public examples for the documented procedure. Run the Unix focused suite, fast checks and both full gates.

## Phase 3 — Implement

- Compared the retained manifest, policy, product, original scope, source history and replay identities locally. Stored an owner-only baseline and checksum separately. Added a public guide with a synthetic pin and a link from the defensive plan.
- No product data or runtime changes in this checkout. Rehearsed changed copies of both revision and policy, leaving the original intact.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | A real input has two fixture requirements. | Low | Specify the false field and absence of the option. |
| 2 | Security | A standalone reader might miss credential handling in the companion guide. | Low | Exclude credentials and raw evidence explicitly. |
| 3 | Data integrity | The same plan can describe a different set of evidence. | Medium | Verify each file digest, the inventory and the accepted head independently. |
| 4 | Simplification | Two classes of pins could be confused. | Low | Name both commands and their respective options together. |

## Phase 4 — Validate

- Ran `scorchkit review-controls --fixture --expect-plan` on the bundled policy and two in-memory copies that changed revision and policy version independently. Four unexamined controls returned. Each change failed with a plan mismatch, exit 1 and no stdout. The original repeated byte for byte.
- Rebuilt the CLI with all features. Independently compared the private inventory, projections, source digests, implementation, commit, engagement and plan. The same two negative checks failed and the original report matched again afterward. Kept the new private record separate. This establishes retained identity only.
- All 61 focused checks passed. Resolved the guide links and checked the cited headings. The development gate passed 14 checks with its seven delivery-only skips.
- No delivery skips requested. No external product or provider access in the replay.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 63.95% line coverage. The transition checked the receipt.
- Updated the baseline guide, defensive plan and roadmap. Submitted AAR-068.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Another build occupied the same executable path during validation. The recorded digest caught the change. | A path can survive a change to the executable. A plan can survive a change to the evidence. | Check the reader binary and input digests independently of the control plan, saved review head and stopped snapshot. | PR-scorchkit-private-baseline-001 |
