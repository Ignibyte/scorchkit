---
title: Share approved offline status and compare saved interpretations — notes
pipeline_id: d53e300f-2961-43f0-a86a-4f50649dfcfe
---

# Share approved offline status and compare saved interpretations — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Use the saved case set and outstanding controls independently, including after Stop. Use the accepted plan and complete snapshot to match an interpretation. Distinguish a catalog entry, an unrelated reply and an observed answer on a particular record.
- The operator requested completion of the final roadmap and acceptance plan, including the runs needed for verification. Build the read-only summary before either host surface.

## Phase 2 — Design

- Read bounded stdin, replay the existing plan and controls, and project only enumerated fields, counts, aliases and normalized observations. A private preview binds the full display and records to a comparison digest. Approval emits a bounded public JSON or text view. No new I/O capabilities, file effects or changes to the underlying serialized report.
- Files include crates/scorchkit-cli/src/lib.rs, src/main.rs, src/cli, src/controls, tests/cli/controls, tests/fixtures/controls, docs/guide/review-status.md and docs/planning/ROADMAP.md, changelog and planning records.
- Run both public examples, verify current and historical summaries and compare repeated reads. Exercise malformed, misbound, oversized and contradictory inputs. Run just review-check, just check and both delivery gates.

## Phase 3 — Implement

- Added review-status, private preview and exact approval, the derived control and panel view, two typed interpretations, cumulative usage checks and the two public examples. The control reader retains pending status privately without changing prior report bytes. Added an operator guide and public CLI coverage.
- Added a separate implementation pin for non-fixtures and optional day precision for source observations. No commands, delivery policy or model behavior changed outside the new offline command. Initial Clippy feedback removed redundant visibility qualifiers from the internal module.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | An unchanged public summary can hide changed evidence. The first tests changed metadata only. | Medium | Replace a cited artifact and brief together. Require a successful replay, the same public counts, a different identity and rejection of the previous approval. |
| 2 | Disclosure | Two subset counters appeared only in the approved JSON. The screen was insufficient to assess both renderings. | Medium | Show cached input and reasoning output in the terminal. Check both fields and inspect both renderings in the guide. |
| 3 | Data integrity | A rising cumulative subset could imply a falling remainder even as total tokens increased. | Medium | Detect decreasing uncached input and non-reasoning output across known readings including a missing intermediate subset. Mark both changes and totals unknown. |
| 4 | Simplicity | Avoid another status schema for proof and review outcomes. | Low | Project from the existing reader. Reuse the CLI harness, vocabulary and source fields. Closed claim and usage rows contain no prompts. All 72 focused checks passed after fixes. |

## Phase 4 — Validate

- Ran `review-status --fixture --preview` and the separately approved terminal output for status-empty.json and status-panel.json. Compared both with the original preview bytes. Repeated a null record, a mismatched approval and a historical replay using the newer reference.
- Observed unknown when absent, zero cases after Stop in A, and two open cases with all four replies and the closing opinion in B. Both had zero verified controls and four outstanding reasons. A's approval produced no stdout on B. The newer reference labeled A historical.
- All 72 selected public scenarios passed under `just review-check`. `just check` passed 14 fast checks with the seven standard delivery-only skips. Both runs included the corrected cumulative subsets and the hidden evidence regression.
- The full validation uses a disposable loopback PostgreSQL instance, browser and pinned offline OMP. No provider, target or live product decision is part of this ticket.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.15% line coverage. The transition checked the receipt.
- Published the CLI workflow, examples and remaining host work in the guide and roadmap. Submitted AAR-070.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | An approval for the visible text alone could outlive its evidence. Subset totals could conceal a counter reset. | Safe totals cannot establish record identity or the continuity of an accounting period. | Bind approval to the private snapshot and both public renderings. Compare each cumulative subset and its remainder before reporting a change. | PR-scorchkit-review-status-001 |
