---
title: Introduce ScorchKit with a runnable offline review — notes
pipeline_id: 54dfa499-8976-474f-9676-0fed5d2d9e51
---

# Introduce ScorchKit with a runnable offline review — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletin. Reviewed tickets 018, 039 and 059, the knowledge register, review evidence and host contracts. Preserve the two exact README census rows. Use one synthetic round and distinguish replay, opinions and independent evidence.
- The operator requested a README refresh, a detailed workflow and agent roster, then commit and push. Confirm this documentation scope through the plan transition.

## Phase 2 — Design

- The reader validates saved inputs. The host controls session access and sends only approved excerpts. Use a diagram, role table, worked example and rehearsal outcome. Preserve references for build features, engagement policy and contributors.
- Change README.md, CHANGELOG.md and the generated ticket, spec, notes, AAR and indexes. No command, transport, skill, policy or evidence format changes. The requested walkthrough and agent descriptions fit this documentation design.
- Check the command from the project root, assignment identifiers, partial and stale replies, links, catalog counts and existing public integration checks. Run just check and both just validate gates against matching content.

## Phase 3 — Implement

- Reworked README.md around a synthetic request, an illustrative SESSION reply, the six review roles, a sequence diagram, the eight review steps and a real example from the synthetic rehearsal. Distinguished the supporting host skills, plugin workflows and managed catalog. Kept the approved release build separate from optional services.
- No deviation from the documentation scope. Consolidated configuration and platform details into links to their existing guides.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The approved ID appeared to be required only on replay. | medium | Require the ID and consistent issuer settings on every real panel call after approval. |
| 2 | Security | The roster appeared to be exposed to the manager model. Reviewer limitations could be mistaken for CLI enforcement. | medium | Keep the roster, raw records and trust pins with the host. Require sanitized opinions and host enforcement. |
| 3 | Data integrity | Raw exports and resuming a stopped review were ambiguous. | low | Describe the minimal projection and verification of the unchanged snapshot before continuing in an authorized copy. |
| 4 | Simplification | Feature lists obscured how to get a first result. The specialist names were hidden in link paths. | low | Lead with a single command, collapse the optional reply, label all six role links and link to the detailed guides. |

## Phase 4 — Validate

- From the repository root, ran `cargo run --locked --quiet -- review-controls --fixture < tests/fixtures/controls/panel.json`. Expected four assignments and no proof. Observed four skill hashes matching the checked-in files, zero replies, blocked closing and zero verified controls.
- Ran the README jq example verbatim. As expected, a single SESSION needs_context reply left TENANT, AUDIT and BUILD outstanding. Closing stayed blocked and all controls remained unexamined. Changing only the round ID rejected the old reply with exit 1 and empty stdout. An ad hoc assertion expected the word assignment. Corrected it to match the CLI diagnostic about a stale or duplicate specialist reply or author.
- The Linux worker passed `cargo test --locked --all-features --test cli foundation_rehearsal` with one test. The Codex plugin contract self-test passed. Checked the catalog counts and role mappings against the release adapter.
- Resolved all 56 local links and fragments in the final README. Compared eight repository skills and six plugin skills with their definitions. Rendered Markdown and Mermaid locally in Chromium. Five tables and all ten messages rendered. At 390 and 1280 pixels the page fit the browser. Removed the draft logo because its white lettering disappeared against a light background.
- Development `just check` passed 14 checks with the six documented delivery-only skips in fast mode. The full gates cover the final wording and links, including the additional explanation of evidence and model roles. Compare HEAD and file hashes before and after each guest run. Preserve the pre-archive receipt for the validation transition.

## Phase 5 — Complete

- The pre-archive DIFF gate passed all 20 checks with no skips and 63.89% line coverage. Both checkouts verified the matching receipt recorded in AAR-060.
- Updated the README and changelog, submitted AAR-060 and recorded the checkout and handoff lessons in the knowledge register.
- Close with `bash bin/pipeline.sh pass complete`. Run the delivery gate again on the archived tree and verify its receipt before the commit.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A fresh build did not make the bare command available. | The example assumed an installed CLI. | Use Cargo from the checkout for the first review. | Run the exact published command before delivery. |
| 2 | A complete panel could sound like proof of coverage. | Reviewer and formal outcomes were described apart. | Put both counts beside the worked example. | Compare the two outcomes before and after a reply. |
