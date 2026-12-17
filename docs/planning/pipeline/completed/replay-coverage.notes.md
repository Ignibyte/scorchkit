---
title: Explain saved review replay and remaining case coverage — notes
pipeline_id: 94fc8cde-61f7-42f0-994d-47188b08c352
---

# Explain saved review replay and remaining case coverage — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Ticket 051 demonstrated stable reports for a saved head, one passing claim and one open case. The ARTEX ledger has a separate independent requirement per case plus the assessment.
- The operator explicitly requested implementation of phases 1–7. The confirmed first ticket boundary in FOUNDATION covers saved input, public summaries and integration checks.

## Phase 2 — Design

- Use src/imported.rs and its projection adapter for the derived summary. Render in src/cli/imported.rs without changing the exploration ledger or the control review snapshot.
- Add a derived reconciliation object to the existing JSON report and the same counts to terminal output. Use existing state, evidence and ledger counts. Update tests/cli/imported.rs, the saved findings guide and the foundation progress record.
- Exercise review-findings on the supplied example with and without a head. Cover failure, rework, duplicate source digests, empty and incomplete exports. Run the unchanged check and both validation gates.

## Phase 3 — Implement

- Added a derived reconciliation object to review-findings JSON and a terminal summary. Each case expects one current check claim. Failed checks are received but cannot count as reported passes. Reports separate unique source digests and independent ledger requirements.
- Updated tests/cli/imported.rs and docs/guide/saved-findings.md. Added the foundation work log. Existing input format, saved head, ledger and control snapshots are unchanged. No new effects.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Historical verification events overstate completed work after a new change. | high | Derive per-case claim counts from the current state and check the reset after another revision. |
| 2 | Security | Accepting an external check could be mistaken for independent verification. | high | Keep check claims apart from the unexamined ledger requirements. No control decision or author identity changes. |
| 3 | Data integrity | Two cases may cite the same evidence. | medium | Count source digests before appending any decision evidence. Exercise a shared digest and an incomplete export. |
| 4 | Simplicity | Including comparison flags in the saved result would break byte parity. | medium | Keep deterministic replay counts and the existing separate expected-head rejection. |

## Phase 4 — Validate

- Ran review-findings --fixture --repository sample/checkout --revision aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa on tests/fixtures/reviews/checked.json in the Linux worker. Reopened with --expect and the published head. cmp verified identical JSON. The terminal and JSON showed two source cases, one current passing claim, one context request and three independent requirements unexamined.
- Removed the second item while retaining the total. The reader refused incomplete export with no report. Two different cases with the same source digest still counted as two cases and one source. A zero-row export retained one independent assessment requirement.
- The fast gate passed 14 checks with its six regular delivery-only skips. Use unchanged just validate on matching Mac and guest inputs before and after archive.

## Phase 5 — Complete

- Pre-archive just validate passed all 20 checks with 63.46% line coverage and no skips. Both copies verified the receipt against identical inputs.
- Updated the guide and changelog, submitted AAR-052 and recorded PR-scorchkit-current-claim-counts-001.
- Archive through the pipeline and rerun just validate against the resulting worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | An operator had to recount current checks after a replay. | The report exposed a pass count without the unresolved denominator. | Aggregate the validated final states and show the ledger gap separately. | Keep tests for a new change after a failed check. |
