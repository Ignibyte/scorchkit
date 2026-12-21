---
title: Ship provider-neutral OMP setup and isolate the console dependency — notes
pipeline_id: 7878a47c-45cb-4e0f-95cb-0aa7f4b6641b
---

# Ship provider-neutral OMP setup and isolate the console dependency — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Reviewed the pinned console contract, its source separation, 087 and 089. Dispatch and a model listing alone do not establish successful provider access. Preserve observed counts and historical evidence.
- The operator requested the remaining setup and tests, authorized native OMP to use the existing Keychain item with live synthetic tests, confirmed retention of the console without a sibling symlink and excluded the unrelated project.

## Phase 2 — Design

- The confirmed provider boundary puts account and model selection in native OMP. Include a user-owned provider setup skill in new projects. Keep all six native roles unpinned. For a compatible upgrade seed missing starter files, preserve operator customizations and support the original CLI for rollback. A prepared native host may use the operator-authorized Keychain reference. Restrict live tests to disposable fictional data. No provider code or credential handling in Docker.
- Keep console source outside the core graph in a real pinned build dependency checkout at target/console-source. Never use a parent path. Preflight verifies physical location, commit and clean inputs. Local build artifacts stay out of the release. No package lock or permission changes. Passive template input, private host configuration and local state, operator-directed provider inference and existing local build execution retain their separate boundaries.
- Update integrations/project templates, packaging, upgrade handling and public acceptance tests. Adjust apps/scorchkit-console/Cargo.toml, bin/console.sh, workspace architecture coverage, console and project guidance, roadmap, security notes and knowledge register.
- Confirm rejection of a linked, missing, wrong or changed dependency. Run just check and both full delivery validations. Use two synthetic model choices, actual native OMP in tmux and the approved live account for a manager, reviewers, restart and builder. Compare prior files, original lockfiles and both inventory stores.

## Phase 3 — Implement

- The 1.1 CLI ships the setup guide and optional provider profile, retains the 1.0 managed path set and image versions, replaces only stock preference hints and preserves custom skill directories. The host profile uses the approved Keychain command in OMP. The first attempt to use it timed out. Live responses remain unverified.
- Added two-provider conversation coverage for every role. The local preview passed all six role pairs, a real 1.0 upgrade and rollback, an intentional file collision and a second upgrade with preserved records.
- Both console dependency declarations now use repository-local build storage. A first check showed SQLx needs all workspace manifests. Included workspace sources, added an offline metadata check and formatted the manifest. The revised checkout passed missing, linked, edited, wrong-pin and clean cases, both lockfiles stayed unchanged and just check passed 14 checks.
- No change to the core graph, scanner behavior, credential storage, operator edits or existing provider selection policies.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Skill mention could pass without discovery. Report tasks could pass without editing tools. | Medium | Accepted. Assert the registered description and all three author tools in real requests. |
| 2 | Integrity | Simulating a prior kit cannot prove managed layout compatibility or stock preference migration. | Medium | Accepted. Bind the original path set and preference bytes, exercise both custom and missing preferences, then separately run the actual prior CLI. |
| 3 | File preservation | Undo could stop on the first failed replacement. | High | Accepted. Check guide conflicts first, record only successful replacements and attempt every undo. Real locked release file in a disposable project preserved all originals. |
| 4 | Security and clarity | A prompt sends metadata before proving delegation. | Medium | Accepted. Document local task listing and separate live verification. |
| 5 | Console | Continuing after clone failure could modify a pre-existing source checkout. | High | Accepted. Reject linked or occupied destinations and stop on failure. |
| 6 | Simplification | A stale mirror instruction and duplicated pin could drift. | Low | Accepted. Supersede historical advice and check the helper pin against the manifest. |

## Phase 4 — Validate

- Ran the distributor package command, verified SHA256SUMS and ran python3 -B integrations/project/tests/acceptance.py against the complete ARM64 kit. The CLI digest was 4efbb520c436e59a9a6b2595d5fd63dcce5de660546f746ecc6ff6326948b0a6.
- Expected empty projects to stay independent, roles to follow OMP routing, local modules to compile and retained records to survive rollback. Native tmux sessions delivered all six assignments through two scripted providers. Checked discovery, empty and outside contexts, Docker report output, invalid inputs, snapshot recovery, managed edits, collisions, changed preferences, missing preferences and restart. All passed. These providers cannot verify live sign-in.
- With the original 1.0 CLI, tested an immutable release lock and confirmed full recovery before successful upgrade, rollback and upgrade. Backed up the operator project and upgraded in place. Both original records, identity, storage and 27 operator and state files matched. The installation retains the old CLI.
- Physical console preflight and just check passed after the metadata correction. The full gate runs directly against this checkout with disposable PostgreSQL.
- The initial Keychain request timed out despite the model appearing in the list. After the operator approved access in macOS, native OMP 19.8.4 returned ORCHARD-42 from Blackfrost DeepSeek-V4.1-Flash-1214-Derisked. The test used a disposable agent directory with the same provider entry and no copied credential. Only fictional data went to the provider.
- Started Fictional Orchard with the installed kit and ran `scorchkit-project observe --format cyclone_dx modules/custom/example-report/fixtures/inventory.json`. The interactive manager sent a single task with independent build and audit assignments. Verified both child session records for provider, model, assignment, control and final opinion, then compared their answers with the manager response. Both returned needs_context. The count of two lacked both release provenance and event records. The complete original citation was e762b537b7eb48b28fda30b8982f9de09a75238580b16097714d18575de81230.
- Copied example-report to live-summary in that project. The live sk-report-builder wrote only src/lib.rs and tests/expected.txt. Verified the SDK, manifest and fixture against the kit. All 57 original files were unchanged. Reviewed the source and ran `scorchkit-project test-report live-summary` followed by `scorchkit-project report live-summary`. Docker compiled the module and the exported report contained "Inventory total = 2" with the original citation. History matched byte for byte. Retained the example in a new custom module folder on the Mac.
- Closed the private tmux server and opened a fresh server with `omp --continue` in the same project. Checked the restored screen for the original checkpoint, both assignment IDs, the prior opinions, exact citation, one retained inventory and the author handoff. All were present. A new provider request on restart can require another Keychain approval. The first follow-up timed out.
- The first full `just validate` gate passed all 21 checks with zero skips and 64.16% line coverage. Both browser interactions passed, including the independent console using the physical pinned source. Run the gate again after recording live results and after archival.

## Phase 5 — Complete

- Recorded live and scripted results in the roadmap, knowledge register, host guide and changelog. Kept provider selection in native OMP and the private console dependency outside the kit.
- Submitted AAR-090 with the actual Keychain timing and SQLx metadata lessons. Recovery was verified from the restored conversation and session records. A subsequent live response after restart was not confirmed.
- The validation gate passed 21 checks without a skip. Archive through bin/pipeline.sh, then repeat the delivery gate on the archived worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Console SQLx compile | Missing dependency workspace members | Include crate and example workspace inputs | Check metadata during preflight |
| 2 | Native provider response absent | Host credential lookup did not complete before OMP timed out | Keep the native profile separate from project sources | Require a successful live reply before reporting live acceptance |
