---
title: Open a saved ScorchKit review from a project in ordinary OMP — notes
pipeline_id: 25af3416-30ff-4007-8bf1-80f13d27be11
---

# Open a saved ScorchKit review from a project in ordinary OMP — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Compare the original records to the observed output independently. Check the actual interactive client and source records after restart. Carry the exact private record identity separately from its display. Use a fresh isolated context and pinned installation instead of assuming a runnable installed panel.
- The operator requested implementation of the saved-review delivery plan through completion. Start with the missing ordinary conversation. Later tickets address live readings, packaging, CI and installation acceptance.

## Phase 2 — Design

- Reuse the existing bounded projection and private comparison logic. A macOS application owns a private project index, local CLI reads, offline OMP lifecycle and typed display. The OMP interface receives only formatted results. No tools, service credentials, workspace initialization or external requests in this ticket.
- Files include examples/scorchkit-reader.rs, src/cli/status.rs and mod.rs, integrations/reader, docs/guide, SECURITY.md and the top-level README, changelog and planning records.
- Verify the original disconnected profile. Exercise the built Mac application on fresh private roots and real OMP 19.8.4. Exercise ordinary questions, switches, import, restart, rejection, isolation and tamper behavior. Then run just review-check, just check and both delivery gates.

## Phase 3 — Implement

- Added a native host and a bounded status-only Rust program, six measured role files, independent project storage, an isolated OMP terminal and the operator guide. The CLI and terminal checks cover new records, unavailable state, switches, private source paging and reopening.
- Extended existing macOS gate 23 and its CI counterpart to enforce the new public application checks alongside the original simulation. The host renders common questions locally. External text readings and signing remain separate delivery steps.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | An explicit source question could be suppressed or return the selected record for an unknown label. The second location only had a CLI check. | High | Withhold unknown named reports and render an explicit source after selection. Added both cases and a second interactive location. |
| 2 | Data integrity | Restart compared the new selection to its own previous bytes, ignoring changed trust pins. A missing export looked empty. | High | The checkpoint now tracks each source and pins under a digest, compares the old selection with the new one and validates the checkpoint. Separate no-export and changed-selection cases passed. |
| 3 | Security | Account trust and visible aliases needed clarification. Unrestricted local reads by the terminal would exceed the display contract. | Medium | Document private storage, alias visibility and operator trust. Check the UI digest, supply a temporary copy and restrict reads to the runtime, session and system paths. The isolated terminal passed. |
| 4 | Simplicity | The checkpoint copied the full index. An empty reports directory has no consumer yet. The source label could imply raw evidence. | Low | Store only version, location, label and digests. Keep the planned reports directory for attributed readings. The UI and guide identify the local status projection. |

## Phase 4 — Validate

- The baseline command resolved to the existing isolated chat profile. Built the locked release example, ran just review-check and exercised the installed CLI and pinned OMP through python3 -I integrations/reader/test.py with the measured runtime, reader and standalone CLI. Manually asked the interactive project about A, B and an unavailable record and opened the paged source.
- Observed zero, two, one and unknown open cases. All known samples retained zero verified controls. The independent CLI matched the preview bytes. Two interactive projects, changed and unchanged restart comparisons, invalid inputs, missing and altered data, private markers and a substituted role behaved as expected. All 72 focused review checks passed.
- The development gate passed all 14 fast checks. The delivery gate includes the original OMP rehearsal, installed project reader and CLI comparison on Apple silicon.
- Seven delivery-only checks were deferred by fast mode. No provider, external target or public package was required for this local stage.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.15% line coverage. The transition checked the receipt.
- Updated the README, project reader and rehearsal guides, roadmap and security boundary. Submitted AAR-073.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Changing the selection between launches could report the same source. A source question with an unknown label could display the selected review. | A lookup by the new label can find an old copy while hiding the switch from the previously displayed record. | Exercise explicit source questions and cross-session switches through the installed host. Compare the previous selection and its trust inputs with the new selection. | PR-scorchkit-review-application-001 |
