---
title: Coordinate specialist reviews of saved control evidence — notes
pipeline_id: 388f46b8-a375-4b4f-b34c-f520999e1e63
---

# Coordinate specialist reviews of saved control evidence — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Recalled 044, 047 and 048 from the knowledge register, the coordinated review notes and the agent architecture. Pin the current evidence and skill instructions. Use the existing commentary and session logic.
- The operator approved making the rehearsal a permanent feature with skill-specific jobs, repeatable assignments, evidence collection and deterministic completion. This plan applies that approval to a passive review of supplied artifacts.

## Phase 2 — Design

- Architecture approved through the requested manager and specialist split. Add an optional panel to review-controls. One host-chosen round UUID covers one current artifact per applicable control. Bind the normalized evidence snapshot, ordered briefs and skill content to the work IDs. Derive the closing ID only after every distinct specialist has replied. Preserve ordinary commentary, adverse priority, stop replay and default reports. The host supplies pseudonyms. They cannot authenticate identity.
- File manifest includes src/controls.rs and its panel, notes, session and coordinator modules, src/cli/controls/html.rs, tests/cli/controls.rs and control fixtures, six repository skills in .agents/skills, operator and architecture docs, README, CHANGELOG, roadmap and ticket artifacts. No CLI flags, MCP changes, additional dependencies or effects. The host selects the approved model and handles redacted material outside the engine.
- Test through the CLI with shuffled partial and full rounds, exclusions, identity and binding errors, replacement, disagreement, closure, stop replay, HTML escaping and legacy inputs. Use a separate private host run on saved browser observations. Follow with just check and both just validate passes.

## Phase 3 — Implement

- Added the optional panel input and output, versioned assignment digests, six repository skills, dedicated acceptance fixture, linked HTML cards and five CLI scenarios. The manager handles sessions and pseudonyms. The existing note collector validates model replies. The closing summary has its own bounded field.
- No new launch, credentials, storage, networking, CLI flags or dependencies. A trial with four individual skills and one final reviewer on retained PHP application observations showed the need to leave priority with the engine. Clarified the instructions. The skill digest changes only the corresponding assignment.
- The first Linux CLI run used a precompiled binary newer than the transferred sources. Rebuilt the library after refreshing source timestamps. All 21 prior and five new scenarios passed on the dedicated guest. The first check also requested a const accessor. Applied that simplification.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | A nearly full ledger could accept a round that could never fit all remaining replies. | medium | Reserve capacity for all roles on creation. The 124 and 125 note cases cover both sides of the four-role boundary. |
| 2 | Security | A host may submit an alias or misleading opinion. | high | Validate distinct role pseudonyms and digests, keep identity limitations explicit and retain formal checks separately. Reject unknown fields and encode all displayed text. |
| 3 | Data integrity | A stop test with existing proof gaps could conceal an incorrect terminal state. | medium | Use a signed synthetic SESSION pass with an incomplete, awaiting-close and finished panel. Check both renderers. |
| 4 | Simplicity | A second priority list in closing commentary differed from the workflow. | medium | Keep the closing skill advisory. The manager takes priority from the reader and compares the returned IDs. |
| 5 | Independent review | The independent reader identified both capacity and incomplete Stop coverage. | medium | Both changes are covered by the public CLI. No other blockers reported. |

## Phase 4 — Validate

- Ran the commands in docs/guide/specialist-review.md with a current binary and the synthetic panel. One example model reply linked to the session assignment and left the control unexamined. The five added CLI scenarios passed in the 26-case control suite. All six skills passed the skill validator.
- Ran review-controls --expect-plan with the retained PHP lab review, fresh round UUID and four separately hashed sanitized observations. The host used four distinct Daybreak Blue reviewer sessions. The model replies stayed advisory. After revising the closing skill, the CLI rejected the old closing response and preserved all specialist IDs. The replacement closing opinion left one unverified and three unexamined controls.
- Armed the final input on the manager's Codex turn with --arm-session. The existing trusted Stop hook persisted the terminal notice. Two --resume-session calls returned the same ended_with_gaps record. The portable replay matched without the host receipt. Chromium confirmed JSON parity, four working note links and no page overflow at 360 and 1120 pixels with and without forced colors.
- just check passed 14 checks. Its six standard delivery-only checks run under just validate. Use the isolated worker with the original gates, PostgreSQL, verified public metadata, matching Git HEAD and byte parity. Keep private review files outside the repository.

## Phase 5 — Complete

- The pre-archive DIFF gate passed 20 of 20 checks with 63.42% line coverage. The Mac and guest verified the receipt against identical input digests.
- Updated the guide, role architecture, roadmap, README and changelog. Submitted AAR-049 and registered the capacity lesson.
- Close via the pipeline and repeat just validate on the archived worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Four reviewers could run out of ledger space. | Only each insertion checked capacity. | Reserve the whole round. | Cover both sides of the capacity boundary. |
