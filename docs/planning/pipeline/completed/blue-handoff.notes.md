---
title: Guide the first Blue Team project review from the README — notes
pipeline_id: 66baf694-f3ba-4dc9-bbcd-2da6e688e799
---

# Guide the first Blue Team project review from the README — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Reviewed B16–B18 records, the project and distribution guides, first-start and exploration-ledger documentation. The native ARM64 candidate provides a private review and four offline images. The published installer remains on 1.2.0. A connected client alone cannot establish a reviewer or grant a check.
- Confirmed the documentation scope under the operator’s delegated judgment and explicit request to update the README, commit and push on the existing branch. Doctor and status were clear before creation.

## Phase 2 — Design

- Confirmed design under the existing delegation. Use the root README to guide operators to the appropriate version and the existing first-start instructions. The authorization service, installer, signed channel and historical kit stay unchanged. Rollback is a documentation revert.
- Change README.md and update the ticket, pipeline records, AAR, knowledge register and changelog. Preserve the worker sources and its prerequisite local defense implementation. Leave unrelated planning documents outside the commit.
- Exercise the documented commands against a disposable fictional project and compare the brief before and after restart. Verify local references, version pins and the pending pilot. Run just check, full validation and the post-archive gate. Inspect the staged paths and confirm the pushed branch by commit ID.

## Phase 3 — Implement

- Reworked the root README opening and navigation. Readers choose between the local 1.3.16 archive, published 1.2.0 bootstrap, operator CLI and standalone developer setup. The fictional preview and restart use the existing manager brief, with explicit eligibility, evidence and client limits.
- No source or behavior changes. Existing worker prerequisites are part of the Blue Team branch handoff. The unrelated Red Team planning draft remains outside the delivery. Started the development gate for this tree.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Independent correctness and integrity | The published 1.2.0 path linked to a page beginning with candidate-only commands. | Medium | Point to the published inventory example and call out a single project installation channel per user profile. |
| 2 | Independent simplification | The CLI walkthrough ended at a prompt and the longer guide began with a second project. | Medium | Provide an expandable, complete local check and receipt example. Direct Codex users to the registration step in the same folder. |
| 3 | Independent policy | Chained setup should stop on failure. An attempt budget by itself grants no check. | Low | Chain the commands, explicitly select the bundled file and grant, use owner-only files and distinguish the two single-attempt paths. |
| 4 | Lead | The prior README placed release identity after the installer command. | Low | Put version, availability and platform in a comparison before the commands. Confirm each with actual launcher output. |

## Phase 4 — Validate

- Ran the four shell blocks from the README directly through Bash and Zsh on this Mac with the verified 1.3.16 ARM64 launcher, local Docker server and separate disposable homes. The system installation still reported 1.2.0. The examples used no host compiler, credentials, tmux, OMP or model. Confirmed the 102 repository-relative README links and anchors, plus byte-for-byte agreement between `scorchkit review-pilot` and the original pending handoff.
- `scorchkit-project create review-demo --host cli` started the example and a second creation stopped before entering it. Doctor confirmed the kit. The preview produced no manager file. Explicit approval yielded four questions and one attempt. The exact `managed step`, `managed act` and `managed brief` commands produced a matching citation, two packages, no further attempt and three gaps. Both shells returned the identical brief after down and up. Only disposable fixtures and their volumes were cleaned up.
- The `reports/` ignore pattern also covered the source module `integrations/project/runtime/src/ledger/examine/reports/sarif.rs`. Included that specific Rust file in the index without changing the ignore policy. Exported the staged tree with `git checkout-index`. Compared all 208 staged paths to the original files, checked the certificate fixtures, parsed 41 Python sources and built the worker and project runtime sequentially with `cargo build --offline --locked --manifest-path` for each package. Both succeeded with the original lockfiles.
- `just check` passed 14 checks with seven delivery-only checks deferred to `just validate`. No live provider session, UCSOS review, external installer, publication or AMD64 claim. Only the separate Red Team draft stays outside the authorized branch changes.

## Phase 5 — Complete

- Full validation passed all 21 checks without skips. Line coverage was 64.37%. The pipeline checked the receipt before completion.
- Updated README.md, CHANGELOG.md, the ticket and the knowledge register. Submitted AAR-113.
- Close through the repository pipeline and repeat the delivery gate against the archived tree before committing. Push the existing branch only. No release or pilot authorization is implied.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A published-release link could direct an operator to commands absent from that release. | The linked first-start guide now leads with the local candidate. | Link to the matching distribution example. | Compare installed versions and the destination content, including after a heading changes. |
| 2 | A model-free route stopped at the brief. | The text relied on a separate host walkthrough. | Supply the full CLI grant, receipt and restart path. | Run the fenced shell blocks against a disposable project. |
