---
title: Prove the complete synthetic review and independent repair replay before product use — notes
pipeline_id: 5538e015-a42a-4d60-9750-790b9d32e231
---

# Prove the complete synthetic review and independent repair replay before product use — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Reviewed 052–058 receipts, the manager and five role skills, specialist handoffs, trusted callbacks and the scoped repair tests. The last preflight demonstrated cross-host replay of an unanswered panel. The remaining test needs a single complete panel and nonempty saved review followed by a new repair snapshot.
- The user explicitly requested this roadmap in order, previously selected Blue for the specialists and trusted the local project hooks. Only synthetic, sanitized records may be sent for this rehearsal.

## Phase 2 — Design

- Use existing review-findings, review-host, review-controls and trusted callback contracts. The host supplies pseudonymous authors, independent synthetic issuer and saved inputs. Keep only a redacted summary and a provider-independent regression under version control. Do not add a runtime provider dependency or a scanner.
- Exercise a second environment with private disposable roots. Add an end-to-end regression under tests/cli/controls and a portable, redacted guide and decision record. Update docs/planning/FOUNDATION.md, ROADMAP.md, LOCAL-BETA.md, research and guide pointers after observation. Keep private reports, replies, measurements and receipts in operator-controlled scratch or ignored local evidence storage.
- Replay nonempty saved input and a four-control packet. Exercise four separate read-only sessions, early interruption, closing review, trusted Stop, repeated replay, independently signed scoped decisions, conflicting retest, stale and missing cases and cross-host report equality. Verify JSON and HTML, native operation without optional tools, just check and both full delivery gates.

## Phase 3 — Implement

- Ran the synthetic review across disposable Mac and Linux roots with distinct Blue specialist sessions, separate closing review, a trusted manager Stop and an isolated fixture issuer. Preserved the original records and repeated the interrupted, completed, accepted and reopened snapshots. The separate fixture key has been removed.
- Added a joined, provider-independent CLI scenario in tests/cli/controls/repairs.rs. An intentionally mistaken fixture closing opinion cannot turn a reported failure into a pass. The scenario exercises stale replies and Stop, the independent retest and exact reproduction of earlier decisions.
- Recorded the redacted report, earlier receipts and rehearsal checklist. Linked the research, beta scope, roadmap, foundation work log and README. Kept the post-archive receipt as an additional condition to avoid self-referential worktree hashes. Product access remains on hold until it matches.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Aggregate case counts could pass when the wrong part reopens. A workflow status alone does not establish the terminal session state. | medium | Assert the session state, exact case decisions after each signature and both final part outcomes. Reran the focused public scenario successfully. |
| 2 | Security | The host used signed checks and real reviewer sessions while the regression only needs a reported failure and synthetic replies. Interpreting a signed failure or a model summary as proof could misstate the review. | low | Distinguish all inputs, keep the test key specific to fixtures, run the workers without tools, and reconcile the mistaken history statement against the recorded collection. No host configuration, product target or runtime effect was added. |
| 3 | Data integrity | A stale Stop test could be rejected for multiple changes. A default receipt lookup alone would miss a stale archive copy. A new reviewer identity should not change plan approval. | low | Replay an accepted snapshot with a valid Stop and try that same notice after only a conflicting retest. Explicitly check both receipt locations at delivery. Distinguish plan approval from a new checkpoint. Checked the fixture and 14 earlier receipt digests independently. |
| 4 | Simplicity | The short repeat procedure could imply the example exclusion is required. The AAR still needs the pre-archive receipt. | low | Spell out the four applicable controls and the exact regression differences. Reuse the CLI harness and keep the separate delivery condition outside the checklist. Record the pre-archive worktree in the AAR on completion. |

## Phase 4 — Validate

- Ran review-host using a separately pinned manifest in clean disposable directories on macOS and Linux. All 23 files matched, 22 general operations were observed and list_modules responded. Removing and altering a skill failed preflight. Neither excluded program was installed for this run.
- Ran review-findings --fixture --repository sample/checkout --revision with the forty-character fixture revision. Read the two saved rows, retained the original JSON and pinned the control plan. An isolated fixture issuer signed TENANT and SESSION. The first passed and the second recorded the invented failure. AUDIT and BUILD remained unexamined.
- Ran review-controls --fixture --expect-plan with the pinned plan and test issuer key through four distinct skill-bound Daybreak Blue replies and a separate closing opinion. One advisory statement on history disagreed with the recorded completed run. Both readers reproduced the count. An actual manager hook Stop after registration and two fresh --resume-session invocations produced ended_with_gaps, two open cases and review_failure.
- Recorded the synthetic change on the second revision. Verified each part separately, replayed one accepted case, then confirmed that a contradictory receipt reopened server_state alone. The original report matched after all later decisions. Removed the test signing key.
- Compared the two hosts on 12 snapshots, 6 HTML files, 13 error or replay variants and four cold repeats. Both rejected missing pages, stale assignments, duplicate records and untrusted retests. A wrong issuer left zero verified controls. An interrupted closing review remained pending. Offline Chromium checks at 375 and 1280 pixels confirmed all six HTML outcomes with no external requests.
- Ran cargo test --offline --locked --all-features --test cli foundation_rehearsal and the workspace lint. The CLI regression passed after adding explicit decisions and the single-change Stop test. Checked 465 local links in 25 documents and mapped all 33 source decisions. just check passed 14 checks with six full-only skips.

## Phase 5 — Complete

- Pre-archive just validate passed all 20 checks with 63.89% line coverage and no skips. Both copies verified the receipt against identical inputs.
- Updated the guide and changelog, submitted AAR-059 and recorded PR-scorchkit-foundation-replay-001.
- Archive through the pipeline and rerun just validate against the resulting worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | An advisory summary suggested absent history. | The reviewer interpreted a narrow sanitized view. | Retain the original response and compare the completed count and signed check state across both readers. | Require a recorded source for each formal claim. |
| 2 | A case count could conceal the wrong reopened part. | The initial public regression asserted only the aggregate and next action. | Verify both parts, every affected case state and the terminal session directly. | Test rejection of the same Stop after changing only one retest. |
| 3 | The ordinary receipt command could miss a stale stored copy. | The default lookup uses the Git directory. | Verify the archived copy explicitly against the same tested worktree. | Keep delivery hashes separate from the files they identify. |
