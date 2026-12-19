---
title: Keep missing controls visible when a saved review is empty — notes
pipeline_id: fc685d60-4014-4002-9a85-600e85f33d36
---

# Keep missing controls visible when a saved review is empty — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. An empty export with unknown processing cannot establish completeness. Preserve the stopped snapshot independently of a later fix and retest.
- The operator requested the remaining offline review and testing. This step uses only the existing private records. Unavailable independent receipts stay explicitly open.

## Phase 2 — Design

- Compare a pinned saved projection with the current reader through stdin. Render a private, non-executable status document with no raw text from untrusted inputs. Keep any missing evidence separate from workflow success.
- Files include docs/guide/private-baseline.md and tests/cli/controls.rs, changelog and planning records.
- Compare source reconciliation, case counts and coverage. Verify negative inputs and a repeated terminal replay with public CLI cases. Run focused, fast and full gates.

## Phase 3 — Implement

- Reconciled a retained review and its unmodified terminal snapshot locally. Created a separate private summary with no links, active content or raw evidence. Added a public CLI regression and documented why a zero case count cannot resolve a control.
- During report preparation a temporary helper shared a standard library module name and was imported unexpectedly. Removed the incidental duplicate lines, isolated the helper and confirmed a clean diff for the OMP package. Validate the unchanged host again through the delivery gates.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Checking the four names alone would allow an extra gap. | Low | Require four entries and check each named control. |
| 2 | Safety | An empty cursor could be read as proof that all pages were retained. | Medium | Document both supplied null cursors and the limit on detecting omissions. |
| 3 | Data integrity | Gap names alone could miss a change in the reason. | Medium | Compare the complete outstanding map across Stop. |
| 4 | Simplification | An old Stop could complicate the pending-export test. | Low | Clear the Stop before changing the processing flag. |
| 5 | Correctness | A tmux client detaches from its session. The ticket status will change on archival. | Low | Describe session reattachment. Update the milestone at completion. |
| 6 | Safety | Approval could lapse while detached. | Medium | Require a fresh permission check before presenting any saved view. |
| 7 | Data integrity | Equal cumulative totals can come from separate sessions or a reset. | Medium | Bound each counter by source, session and period. Flag decreases. |

## Phase 4 — Validate

- Before the operator changed the scope, ran `just review-check` and exercised `review-controls --fixture` with the inventory, empty history and a matching Stop. The 62 focused checks passed. The example kept zero open cases and four gaps, including each original reason. It rejected a pending export.
- Separate private reads matched the retained case, initial and terminal reports. Six changed copies failed without a partial result. The available records cannot establish a genuine repair or release readiness.
- The operator then requested build work only and no further runs. The already-started `just check` finished with 14 checks passed and seven delivery-only skips. No full validation or delivery receipt exists for this ticket.
- Added documentation linking the synthetic example to the proposed read-only tmux status in README.md, docs/guide/defensive-review.md and docs/planning/ROADMAP.md after the development check. These edits are unvalidated. No live agent connection was added.
- Keep this ticket active at validation. Do not start tests, provider turns, product work or delivery gates under the build-only instruction.
- The operator subsequently requested a finished roadmap. Added the remaining software milestones, separate product evidence requirements and a companion acceptance plan in `docs/planning/REVIEW-ACCEPTANCE.md`. Linked the plan from the README, OMP guide and defensive guide. The two public examples distinguish zero cases, two open cases and unavailable records. They describe expected displays only.
- Reviewed the existing fixture and rehearsal descriptions as text. The original host observed the callback and the other host replayed the record. The roadmap edits introduce no runtime behavior. No new tests or gates ran, and acceptance of the combined workflow is still open.
- The operator subsequently authorized validation and the runs needed to finish the final roadmap. Resumed the active ticket with doctor and status. Repeated the 62 focused CLI checks including the three named scenarios. The fast gate passed 14 checks with seven delivery-only skips, and the link check resolved 200 references. Reconciled the added planning text with the independent reviewers before full validation. No product run, private data transfer or delivery skips requested.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 63.95% line coverage. The transition checked the receipt.
- Updated the README, review and OMP guides, roadmap and acceptance plan. Submitted AAR-069.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Readers could interpret a zero count or a completed conversation as clearance. A previous development helper also shadowed a standard module during report preparation. | A zero case count is compatible with a gap on every control. | Check the open cases and every outstanding control reason separately before and after a terminal event. | PR-scorchkit-saved-reconciliation-001 |
