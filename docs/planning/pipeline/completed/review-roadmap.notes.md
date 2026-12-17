---
title: Finalize the review roadmap and assess external tools — notes
pipeline_id: ab3cbbcd-3147-4925-b780-f1249c61df2d
---

# Finalize the review roadmap and assess external tools — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. The 048 and 049 notes and standing rules separate host sessions from formal evidence. The agent architecture disagrees with the current MCP catalog about HTTP. Reconcile the applicable operator pages first.
- The operator explicitly requested roadmap finalization and documentation followed by thorough delegated research with a clean-room boundary. That scope confirms this documentation plan.

## Phase 2 — Design

- The requested order and clean-room rule define the design. First update the roadmap, readiness page, README and agent and plugin guidance. Then split research by category and reconcile the independent assessments. Use linked Markdown in docs/research plus ticket, knowledge and changelog records. No changes to executable code, trust policy, skills or dependency manifests.
- Compare command boundaries with the current MCP reference, read primary sources beyond landing pages where available, check all requested entries, test relative links and run the unchanged gates. Restrict any standalone trial to an isolated local fixture.

## Phase 3 — Implement

- Reconciled delivery and five next milestones in the roadmap and readiness decision. Linked the roadmap, host and research pages from the README. Updated the agent architecture, plugin workflow and supported tools checklist.
- Split primary research across three specialist reviews and a manager review. Recorded 29 repository decisions, two analyses and two vendor comparisons in docs/research. Reviewed 28 available repository snapshots and used package evidence for the missing Vetto repository.
- Exercised the Guardana file reader and AgentShield configuration scanner twice each on the final synthetic fixture sets, offline and without host mounts. Documented the input variations, measured output, distribution identifiers and limits. No new adapter, provider, approval, external target or product change.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | General MCP, the inventory session and repository skills had conflicting descriptions. | medium | Distinguish the transports and assignments. Link the current catalog and require a stop at unavailable operations. |
| 2 | Security | Candidate tools could be confused with supported adapters. | high | Separate research from the installation inventory. Restrict measured trials to synthetic files in temporary offline containers. |
| 3 | Data integrity | A successful command can omit closure evidence or read zero files. | high | Compare complete, incomplete, empty and conflicting fixtures. Record exit status, evidence and coverage separately. |
| 4 | Simplicity | Multiple sources propose overlapping managers and skill systems. | medium | Keep one roadmap, four specialist assignments and one decision per supplied reference. Map AgentShield to ECC with a separate trial. |

## Phase 4 — Validate

- Checked 229 local links and anchors across 14 pages. Reconciled 33 unique decisions and 11 original priorities. Matched 125 distinct pinned paths across 30 source trees. The PoC Index tree was truncated but included every referenced path. No assumption of complete upstream coverage.
- Guardana analyze-trace on seven synthetic inputs distinguished missing promised closure, lost spans and invalid types. A valid but uncommitted ending returned 0. AgentShield scan on six synthetic directories distinguished one conflicting permission but returned 0 even for an empty directory. Each final set reproduced in a second clean container.
- The initial just check passed 14 checks. Its six normal fast-mode skips are included in just validate. Run the unmodified delivery gates in the isolated Linux worker, comparing all input hashes and verifying the receipt on both copies.

## Phase 5 — Complete

- Pre-archive just validate passed all 20 checks with no skips. The Linux and Mac input hashes matched before and after the run. Both verified the same receipt.
- Updated the changelog and submitted AAR-050. Recorded the coverage rule in the knowledge register. The research index and individual source notes are the durable record.
- Archive via the ticket pipeline, then repeat just validate against the final worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Exit status alone hid a missing end claim and an empty input. | Tool success describes the work each reader attempted. | Compare counts, closure commitments and unresolved checks. | Keep paired negative cases for every proposed reader. |
