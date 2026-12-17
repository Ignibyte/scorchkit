---
title: Reconcile the roadmap, delivery guidance and host access documentation — notes
pipeline_id: 08ff319f-554d-4f3b-93e1-a4b659a79312
---

# Reconcile the roadmap, delivery guidance and host access documentation — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins or earlier open tickets. Compared 036–038, the exploration
  ledger and the gate register with the current constitution. Keep the original
  validation record, distinguish the two MCP surfaces and avoid a new feature promise.
- The operator requested roadmap reconciliation and documentation cleanup on
  December 16. Limit this ticket to documentation. Account diagnosis is separate.

## Phase 2 — Design

- Keep one current roadmap. Keep completed baseline evidence in a linked
  planning history beside it. Preserve cited anchors and the tested registry
  census. Keep the contributor workflow in the development guide. Host-specific
  account guidance belongs in the Codex guide. No runtime or grant changes.
- File manifest includes README, roadmap, baseline history, ticket index, Codex
  and development guides, MCP and workflow architecture, any directly related
  navigation repairs, changelog and required pipeline records.
- Check local links and anchors, compare status against the intake and ticket
  files, check tool names against the public catalog and exercise both gates.
  Use the operator's documentation request for this documentation-only design.

## Phase 3 — Implement

- Split the old gate contract, evidence and completed sequence into BASELINE.md.
  ROADMAP.md retains the tested registry table, intake anchor, current workflow,
  decisions and links. Updated the README, ticket index, developer and Codex
  guides, general MCP catalog guidance and application workflow description.
- No scope deviations. Left instructions embedded in the six plugin skills,
  runtime, profiles, defaults and gates unchanged. Captured the planning
  mismatch on the roadmap for a separate decision.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Historical mutation requirements read like the current gate. | high | Moved the original contract into dated baseline history and linked the constitution. |
| 2 | Security | The older workflow described retired tools as callable. A general connection cannot establish Blue availability. | high | Documented the missing operations, stop condition and separate per-model check. No fallback. |
| 3 | Data integrity | The README listed 13 packages. Ticket closure directions could leave stale evidence. | medium | Matched 16 package manifests, retained archived evidence and delegated closure to the pipeline. |
| 4 | Simplification | The live roadmap repeated the release record and package layout. | low | Linked the history and authoritative workspace guide. Preserved the intake anchor and registry contracts. |

## Phase 4 — Validate

- Walked README → roadmap → queue and operator guide. Ran
  `bash bin/pipeline.sh doctor`, `bash bin/pipeline.sh status` and
  `bash bin/pipeline.sh check`. Expected one docs ticket, no feature queue
  and an intact pipeline. Observed 039 in validation, no other open tickets.
  The Mac has no project database. Delivery uses the configured guest.
- Ran `bash bin/codex-plugin-contract.sh --selftest`. The six-skill contract
  passed. Compared Markdown tool names with PUBLISHED_TOOLS and review.rs.
  Expected and found 22 general operations, two dedicated tools and no
  general planning verbs. A temporary Python check of the eight edited
  pages resolved all 122 local links and fragments. It also confirmed all
  16 internal packages and closed tickets 001–038. Git diff and typos passed.
- Checked the documented sign-in method with `codex login status`. Used
  `codex exec --skip-git-repo-check --ephemeral --sandbox read-only --model gpt-6-sol --cyber-access-program daybreak_blue`
  from an empty directory with a PONG-only instruction. Expected and received
  PONG with exit zero and no tool calls. No target or repository input.
- Development `just check` on the isolated worker returned 12 passes,
  two failures (Audit and Deny could not resolve the upstream advisory host)
  and six fast-mode skips. Run both full gates through the documented
  `scorchkit-validate` launcher with verified snapshots and PostgreSQL.
  Verify each generated receipt against identical guest and host content.

## Phase 5 — Complete

- The full pre-archive DIFF gate passed 20 of 20 checks with no skips.
  Line coverage was 62.54%. Audit and Deny passed with verified public
  snapshots. The guest and Mac verified the same worktree receipt
  `fb33150ffe7b5cee481e6cb64d0c1c767ba8f6c959d5c54764c3061ce700138c`.
- Updated the roadmap, baseline history, operator and architecture guides,
  ticket index, README and changelog. Submitted AAR-039 and both register
  entries on 2026-12-16.
- Use `bash bin/pipeline.sh pass complete` to archive and close 039.
  The archived content requires a second full validation and receipt.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Workflow docs claimed retired operations. | Historic plugin instructions remained visible. | Documented the discovery boundary. | Compare each workflow with its actual tool list. |
