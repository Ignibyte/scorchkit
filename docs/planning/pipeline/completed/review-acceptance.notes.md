---
title: Verify the combined defensive review on both fictional snapshots — notes
pipeline_id: ffadf811-9ddf-41cf-b2ee-c7cf977ff4ba
---

# Verify the combined defensive review on both fictional snapshots — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Observe both read-only terminals, the cleared histories and each rejection reason. Separate an observed reply from program selection or entitlement. Independently check the exact approved summary and the displayed subset totals. Keep software acceptance on fictional data separate from Lotline proof.
- The operator requested completion of the roadmap and acceptance checks, including runs as needed. Only aggregate fictional data may enter either conversation.

## Phase 2 — Design

- Use one approved aggregate per example, observed independently in each client. Compare structured claims and usage with separately replayed facts. Keep provider and client details in the operator record. No shipping integration can transfer tasks or data to a provider.
- Files include README.md, docs/guide, docs/planning/ROADMAP.md, docs/planning/REVIEW-ACCEPTANCE.md and the fictional integration scenarios, changelog and planning records.
- Record the exact release and fixture, compare each claim and control, repeat the operator scenario with both clients offline, and assess all acceptance rows. Run just review-check, just check and both full gates.

## Phase 3 — Implement

- Compared the same two fictional screens in four fresh text sessions. Checked all 12 typed claims against the saved reports, reconciled client usage, and recorded the public aggregate observations in tests/fixtures/controls/reader-observations.json. Extended the public terminal rehearsal and documented the 13 acceptance results, limits and offline replay.
- The window-loss exercise exposed a missing indication on the surviving view. Added a fixed footer in integrations/status/view.py to identify the unavailable peer and historical readings. No approved screen bytes, prompt forwarding or execution capabilities changed. Reran the terminal checks with both lost roles and both full source reports.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Checking the status disagreement list alone would make the comparison depend on its own implementation. | Medium | Independently recompute expected open cases and verified passes from review-controls. Check all 12 claims including no release authority and compare both full source reports after replay. |
| 2 | Disclosure | A generic lost-window footer removed the role label and detach hint. | Medium | Name the missing role, mark prior readings historical and retain a detach hint. Check both losses at 80 columns in the terminal test. The public example holds no raw answers or actual session identities. |
| 3 | Data integrity | Aggregate usage totals would not catch swapped timestamps, changed cache counts or reasoning subsets. Comparing a new version with an old reference also reverses the intended direction. | Medium | Match each observed UTC time, input, output, cached and reasoning count against the date-specific measurements. Require a different ID and rejection of old readings after a reader version change. |
| 4 | Simplicity | The reviewed CLI revision could be confused with subsequent changes to the terminal adapter. | Low | Label the source CLI revision and the final viewer separately. Keep manual client observations, replayed answers and the simulated panel distinct. Gate the final archived tree again. |

## Phase 4 — Validate

- Ran four isolated text turns on the previously inspected synthetic status screens. OMP reported DeepSeek V4.1 Flash through Blackfrost. A separate ephemeral Codex client requested GPT-6 Sol with Daybreak Blue. The two clients received byte-identical user content per example. The local events show no tool calls. No independent server program attestation or invoice was available.
- At 18:41 UTC on 19 December 2026, the OMP answers reported 0 and 2 open cases, both with 0 verified and no release approval. The independent answers agreed. Matched all 12 fields to the original reports and compared the four time and token records. Counted reasoning only once. Two price references and an independent decimal calculation supported the estimates.
- Ran the guide’s two jq and review-status --fixture --preview examples, the real tmux client rehearsal in integrations/status/test.py and just review-check. The annotated summaries kept both original decisions before and after reattachment. Both full control reports matched byte for byte. Recorded all 13 rows, including two erroneous approvals, the two missing-window cases and withdrawal.
- All 72 focused checks and 14 development checks passed. The seven standard fast-mode skips are covered in the full gate with disposable PostgreSQL, browser, installed OMP and the isolated terminal tests. The acceptance record covers software on fictional records. No product activity, issue closure, third-party target testing or private upload.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.13% line coverage. The transition checked the receipt.
- Updated the README, operator and comparison guides, roadmap, acceptance record and status rehearsal. Submitted AAR-072.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Window loss was visible to the operator outside tmux but initially left the surviving view ambiguous. Totals alone could also conceal changed usage records. | An old reply, an open window and a verified control are different observations. | Compare each interpretation to the original control report. Check each turn and subset independently before adding usage. Keep window availability outside the immutable evidence. | PR-scorchkit-review-acceptance-001 |
