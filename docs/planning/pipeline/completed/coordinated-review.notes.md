---
title: Coordinate saved reviews, capture host stops and reconcile Daybreak history — notes
pipeline_id: 4a85dd25-a5be-4215-9422-4ae20b46d501
---

# Coordinate saved reviews, capture host stops and reconcile Daybreak history — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge:
- Operator confirmation:

- The 045 stop replay and exploration ledger require one stable decision per snapshot. The 047 coverage rule requires historical references without stale passes. Reuse the imported projection, control snapshot and explicit host separation.
- The operator requested execution of the ordered five steps including the coordinator, callbacks, read-only Daybreak and Lotline review. This confirms this step within the stated boundaries.

## Phase 2 — Design

- Architecture:
- File manifest:
- Regression test plan:

- Compute the bounded workflow from the normalized snapshot and stop state. Validate an optional history envelope alongside the existing Daybreak projection. A host skill uses the read-only connector. For the Unix CLI use owner-only, descriptor-relative, no-follow checkpoint storage under the current project. Registration pins a plan and snapshot to one host session with a fixed deadline. Terminal delivery is first-writer-wins. Child callbacks are observations. Replay recomputes decisions from the supplied document. Never trust chat, issue continuations or fetch from inside the engine.
- Files include src/controls, imported projection, CLI and arguments, Codex host adapter, operator guide, security policy, integration scenarios, roadmap and changelog.
- Exercise the public CLI and project hook commands, including untrusted host messages, restart, interrupted and missing callbacks, unsafe paths, replay, conflicting events, provider status and HTML parity. Compare a private Lotline replay against local gate evidence.
- The operator requested this design through the ordered plan. Preserve existing CLIs, scanner evidence and policy. Only opt-in local checkpoint storage in the host adapter. No new scanner or provider effects in the reader.

## Phase 3 — Implement

- Files and behavior changed:
- Design deviations:

- Added a versioned coordinator to JSON and HTML, with one bounded evaluation over the snapshot. Added opt-in Unix registration and replay for project-local host callbacks with private atomic storage and a one-hour deadline. Added a host skill and read-only Daybreak history reconciliation. Preserved the earlier stop identities. Kept the private product report and generated machine paths outside Git.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | A failed check could be hidden behind an inventory request. | medium | A failing public test exposed the order. Reopened cases, failures and conflicts now come before missing counts. |
| 2 | Security | A callback could disclose messages or write through a redirected checkpoint. | high | Accept only fixed event types, bind a UUID and working directory, discard messages and use a locked owner-only directory with no-follow descriptors. Reject links and unsafe permissions. |
| 3 | Data integrity | Repeated stops, altered snapshots or a mismatched provider page could change the outcome. | high | Pin each registration to one normalized revision. Reconcile exact scope, totals, cursors and run IDs. Reject conflicts and preserve all control gaps. |
| 4 | Simplicity | A second decision engine for hooks would drift from manual replay. | low | Translate one terminal notification into the existing stop record. Derive the workflow from the same snapshot in both renderers. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

- Ran `scorchkit review-controls --fixture < tests/fixtures/controls/inventory.json` and `scorchkit review-hook --print-config`. Used separate processes for `--arm-session`, child and terminal callbacks and `--resume-session` with the pinned plan. Duplicate stops replayed the same decision. An interruption preserved outstanding controls. Replayed both the Mac and Linux commands. Exercised the generated command directly with synthetic events. Codex discovered all three project-local hooks without configuration errors. Automatic invocation still depends on the operator trusting the definitions. Read the connected repository history and all-status findings page without launching any work. Reconciled the private product replay with retained gate records and unchanged test sources. An unsigned recorded pass stayed unverified. Three other controls remained unexamined. A manual end retained all four gaps. Compared the embedded record to the JSON output and opened the private views at two widths with and without forced colors in isolated Chromium. Checked through the public CLI in the isolated guest. Ran just check with 14 passes, zero failures and six fast-mode skips. Validation uses a dedicated guest Cargo cache with upstream metadata verified on every run.

## Phase 5 — Complete

- Docs updated:
- AAR submitted:
- Archive:

- Both copies of the 98f8b145254c758bd8f32137b4c0b42c4ad9cca79b0328f981a1b42fe91cc599 pre-archive worktree passed receipt verification.
  DIFF validation passed 20 of 20 gates with 63.34% workspace line coverage.
  All 21 control review scenarios ran. Verified registry metadata and both advisory checks.
- Updated the operator guide and changelog. Submitted AAR-048 and its knowledge entry on 2026-12-17.
- Close through the repository pipeline. Revalidate the archived worktree before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A partial inventory initially took precedence over a saved failed check. The public CLI scenario exposed the ordering error. | Host events cannot supply evidence, change scope or convert an empty page into a verified control. | coordinate retained evidence, record opt-in project stop events and reconcile read-only Daybreak history by revision. | Prioritize adverse evidence before requesting missing inputs. Replay host events against a pinned snapshot without granting execution authority. |
