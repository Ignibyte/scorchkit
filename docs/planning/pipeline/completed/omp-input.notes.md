---
title: Keep ordinary text local in the OMP review panel — notes
pipeline_id: c3b86b3b-ab6b-4c69-a864-7adb4abb00a0
---

# Keep ordinary text local in the OMP review panel — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Tickets 062 and 063 verify the synthetic workflow and offline boundary. Neither tested plain text.
- Operator asked for investigation of the visible error and actual testing. Reproduced five provider retries and EPERM in a separate tmux window.

## Phase 2 — Design

- Preserve the existing offline launcher. Return handled true from the OMP 19.8.4 input event and show local guidance. Match the operator’s request by driving real tmux on the exact reported input.
- Files include integrations/omp/extension.ts, integrations/omp/test.ts, docs/guide/omp.md, CHANGELOG and planning records.
- Verify the prompt in tmux before doctor, confirm no retry and continue existing fixture flows unchanged. Run just check and both delivery gates.

## Phase 3 — Implement

- Changed the OMP input event result from action to handled, showed a local reminder and preserved slash command dispatch. Added an installed tmux regression before doctor and updated the operator guide.
- An early local test consumed slash commands as well. Passing those to the native dispatcher restored doctor and quit. No change to worker permissions or network configuration.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Plain input is handled before chat dispatch. | Info | Confirmed with the pinned binary and ordinary text. |
| 2 | Compliance | An unrecognized slash command fell through to chat and retried. | High | Reproduced the typo. Restricted dispatch to the registered command and native quit aliases. Added a typo regression. |
| 3 | Data integrity | Reminders need no persistent writes or copies of the input. | Info | Kept text out of the fixed widget and the round store. |
| 4 | Simplification | Use an immediate local reminder. | Low | Kept the input branch local with no calls to the command server. |
| 5 | Lead | The full interactive test intermittently found a directory after shutdown. | Medium | Disabled predictive typing in the disposable home, shortened the idle grace and waited for the private daemon socket. Kept the strict cleanup check and report leftover names. |

Additional files include integrations/omp/launch.ts and integrations/omp/provider.ts for temporary home cleanup. The initial trial left an idle predictive helper for up to 15 minutes. The revised trial found no private UI home or helper after quitting. No changes to permissions or sandbox rules.

## Phase 4 — Validate

- Ran `node integrations/omp/test.ts "$OMP_BIN" "$SK"` on the installed OMP 19.8.4 public interface. Sent `are you working`, `/scorhc doctor`, then `/scorch doctor` in tmux. Each restart showed both reminders, six matched skills and no EPERM or provider retries.
- Exercised `/scorch review sample 8 refusal`, restart, resume, close and report. The independent Rust replay matched. Interrupt recovery and the final private directory check passed. The fixture used synthetic local responses only.
- `just check` passed 14 fast checks. The seven slow checks are covered by the full gate with local Chrome and a disposable PostgreSQL 16 instance. Run `just validate` before passing validation and again after archiving.

## Phase 5 — Complete

- The first full run passed 21 checks with zero skips and 63.95% line coverage. The pipeline verified the matching receipt.
- Updated the OMP guide, changelog and knowledge register. Submitted AAR-064.
- Archive through pass complete and rerun the full gate against the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Plain text reached a blocked provider. | Incorrect OMP result shape. | Consume plain text and typos locally. | PR-scorchkit-omp-input-001 |
| 2 | A temporary home survived shutdown. | Background helper outlived the UI. | Disable prediction and wait briefly for shutdown. | PR-scorchkit-omp-input-001 |
