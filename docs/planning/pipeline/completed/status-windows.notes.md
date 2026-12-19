---
title: Display one approved status in two read-only tmux windows — notes
pipeline_id: fb1c5129-76ea-4dcd-8be4-b6df9767f5b6
---

# Display one approved status in two read-only tmux windows — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Approve the private version and both renderings. Demand a separately confirmed screen digest. Measure the executable against a separate trusted pin. Keep it outside the agent extension. Observe the actual client and the independent state, including detach and missing windows.
- The operator requested the final roadmap and the runs needed for verification. The communication milestone covers approved displays only.

## Phase 2 — Design

- A local Python adapter reads one bounded screen from stdin. Check a separately supplied screen digest and the absolute tmux executable before creating any display. Keep the server in a private temporary directory, isolate the environment, bound the lifetime, audit to stderr, and use only process-free panes and read-only clients. Release on withdrawal or failure.
- Files include integrations/status, bin/gate.sh, .github/workflows/ci.yml, SECURITY.md, the review guide, the tmux walkthrough, README.md and docs/planning/ROADMAP.md, changelog and planning records.
- Drive the public entry point in a disposable terminal. Compare actual captures, process metadata, history, screen digests, losses, termination and negative cases. Extend the existing macOS offline gate. Run the focused CLI, development and both receipt-producing checks.

## Phase 3 — Implement

- Added a standalone Python viewer and public PTY rehearsal. It displays an independently pinned review-status screen in two empty panes on a new private server, prompts the local operator per visit and clears the display and history after detach. Added the exercise to gate 23 and the Apple silicon CI lane. Documented capabilities, trust, common interruptions and basic operation.
- The first attachment found that macOS tmux rejects the /dev/tty alias. Use the verified foreground terminal device. Read-only mode blocks normal window switching, so choose the role on each reattachment. The same approved screen is present in both empty panes. No existing user session is accessed.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | A rejected nonterminal invocation could pass negative tests because it lacked a terminal. | Medium | Assert the entire reason for the binary, screen, length and format rejections, including a control sequence and an overlong line. |
| 2 | Disclosure | Termios cleanup alone can leave the last frame visible if a client is interrupted. The invoking terminal can also contain private preview values. | Medium | Erase the abnormal display and restore the screen and cursor. Assert the terminal reset in a real PTY. Keep the outer console private and end sharing before detach. |
| 3 | Data integrity | The example called a policy denial a refusal and did not say when window losses are detected. | Low | Name policy_denied correctly. Document the check at detach and before the next visit. Verify the surviving pane, both losses and unchanged source reports. |
| 4 | Simplicity | The read-only client cannot use ordinary window switching. Renaming a CI check could also affect existing branch rules. | Low | Offer a single selection on every visit and retain the existing job name. Four initial and three corrected black-box runs passed. No new forwarding surface. |

## Phase 4 — Validate

- Ran the guide flow with the approved panel screen, independently checked tmux and real terminal. Chose Manager, detached, confirmed Reader, detached and withdrew. Both captures matched the approved bytes. The client flags included read-only and both pane PID and tty were empty.
- Ran `python3 -I integrations/status/test.py "$SK"` on the installed tmux 3.8 and locally built CLI. Missing, historical, current and annotated cases reproduced. Each detach cleared both panes and scrollback. Either remaining view survived loss of its peer. The terminal reset after interruption and all negative cases produced the expected refusal or withdrawal.
- The 72 focused CLI scenarios and 14 fast checks passed. Seven delivery-only checks run with PostgreSQL, browser and installed OMP. Gate 23 now exercises the new viewer after OMP succeeds.
- No live provider, target, pre-existing tmux session, callback enrollment or private product data used. This check covers the display only.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.14% line coverage. The transition checked the receipt.
- Updated the README, threat boundary, status guide, tmux walkthrough, CI, gate 23 and roadmap. Submitted AAR-071.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | The macOS client rejected the generic tty alias. An interrupted client could leave an alternate screen visible and a generic negative test could pass solely because its terminal was absent. | A successful process exit or a blank stdout cannot establish which screen appeared or why it was withheld. | Use the actual foreground terminal, compare both live captures and cleared histories, and require each rejection to match the intended reason. | PR-scorchkit-status-windows-001 |
