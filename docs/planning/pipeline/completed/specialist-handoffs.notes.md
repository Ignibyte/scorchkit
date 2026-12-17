---
title: Reconcile incomplete rounds and preserve specialist reassignment history — notes
pipeline_id: ec8f5313-6d60-49dc-97e0-62f7ddaae45e
---

# Reconcile incomplete rounds and preserve specialist reassignment history — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. The prior roster uses a frozen base and a bounded opinion ledger. The projection already rejects any partial source page. Use its validated case count and preserve sibling assignment IDs.
- The owner confirmed the seven-stage roadmap including the existing four specialties, reassignment and the saved-page demonstration in 2A–2C.

## Phase 2 — Design

- Extend src/controls/panel.rs and notes.rs, the source citation index, coordinator and src/cli/controls/html.rs. Keep empty extensions outside legacy identities. Link progress and historical opinions by digest.
- Use optional typed gaps and bounded prior replies with reasons. Derive successor IDs from the prior assignment, normalized note and reason. Keep the verified source and role counters outside the snapshot. Update docs/guide/specialist-review.md, foundation references and tests/cli/controls. No new effects.
- Use real CLI processes. Cover interrupted restart, drift, duplicate and stale replies, old and replacement author attribution, repeated reassignments, removed pages, premature close, a partial roster in both exports and unchanged coverage. Run just check and both full gates.

## Phase 3 — Implement

- Extended src/controls/panel.rs with bounded replay of gaps, original replies, reasons and successors. Added the handoff object and retained superseded notes separately from current commentary and counts. Linked both classes of opinions in HTML. Added tests/cli/controls/handoffs.rs and updated the specialist guide.
- After checking a partial handoff, carried all three validated counters from src/imported.rs through remediation to the display instead of reconstructing both sides of the fraction. They stay outside the sealed snapshot. The initial fast check reported a borrowed-value lint on a gap, corrected by passing a reference. No dispatch or new effects.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | An interrupted role needs an explanation without invalidating completed sibling work. | high | Bind gaps to current assignment IDs. A new Stop revision includes gaps, while new replies can reuse the same outstanding assignments after a fresh start. |
| 2 | Security | A superseded specialist could return late or serve as the supposedly separate closing reviewer. | high | Bind successors to the prior assignment, normalized note and reason. Reserve historical author identities through closing. |
| 3 | Data integrity | A reconstructed source total could hide the distinction between a missing page and a missing specialist. | high | Use the existing validated projection counters and reject incomplete exports. Keep source, return and verification counts separate. |
| 4 | Simplicity | A parallel review ledger would need another replay protocol. | medium | Extend the existing bounded commentary and roster. Preserve earlier note IDs, unchanged v1 snapshots and existing prioritization. |

## Phase 4 — Validate

- Ran review-controls --fixture with panel.json and the checked.json saved export. The prior unextended SESSION assignment 55b5f47faa6b955f229218b5f7d64b530cd7422ae1703e5e13f5b0e12444ec97 and snapshot bb89deda483b71a78db6859fe071c976129eac4d501d533d86831db86b5807f1 matched the previous binary. Reopened a stopped two-of-four round in fresh processes with identical reports. AUDIT was interrupted and BUILD budget-limited. Both retained source records were present and no controls were verified.
- Adding an AUDIT reply left one missing BUILD response in JSON and HTML, with two expected, received and accepted source rows. The reader refused an early close, a missing page and a stale SESSION response. A successor left one original dispute attributable and four current opinions. The jq reassignment example produced one prior opinion and no current replies.
- Ran all four handoff integration scenarios, compared the embedded HTML record with CLI JSON and resolved 347 local links. The corrected just check passed all 14 fast checks with six delivery-only skips. Run just validate twice with no skips on matching inputs.

## Phase 5 — Complete

- Pre-archive just validate passed all 20 checks with 63.57% line coverage and no skips. Both copies verified the receipt against identical inputs.
- Updated the guide and changelog, submitted AAR-054 and recorded PR-scorchkit-handoff-history-001.
- Archive through the pipeline and rerun just validate against the resulting worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | An unanswered role had no durable explanation. | The earlier reply contract represented only success or absence. | Accept a bounded gap with the outstanding assignment and show a separate source count. | Replay a partial Stop and change one gap to confirm rejection. |
| 2 | The initial summary derived both sides of a source fraction from case count. | Only the final case map was retained by the control reader. | Carry through the projection counters outside sealed state. | Compare expected, received and accepted rows in the handoff and reject incomplete pages. |
