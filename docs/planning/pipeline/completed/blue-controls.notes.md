---
title: Evaluate saved tenant, session and audit test results — notes
pipeline_id: bda4cb55-5845-4b90-b456-552f4b7ef8a0
---

# Evaluate saved tenant, session and audit test results — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the original control reader, plan normalization, signed cases, input and replacement checks, evidence architecture, B06 issuer reuse, B11 selection and B04A grant rules. The local offline fixture reported a SESSION failure despite a passing summary, with verified TENANT, BUILD and AUDIT. Use the same decision code and the footprint approval and revision mechanism.
- Confirmed B12 under the operator’s explicit overnight decision delegation. Carry all 4 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Extend core footprint.rs with optional validated pins that serialize only when supplied. Link the offline controls module and exact skill digests into the runtime Docker build and share its case list and issuer verifier. Add a controls criterion, a 512 KiB formal input projection and an optional pinned public key in runtime/src/ledger. Restrict managed grants, brief and installer/managed.py to that control. No panel responses, account traffic, service tests or arbitrary scripts in this operation. Require an exact source and release, approved fixture marker and matching plan ID. Keep case gaps, conflict and exclusion reasons in the bounded receipt. Exercise all four original outcomes, omissions, withdrawals, source replacement, conflicts, unselected and excluded policy, direct and assigned CLI/MCP, restart and redaction through tests/controls.py. Bump the local kit, retain old releases, original volumes and the prior footprint for rollback. No destructive schema migration.

## Phase 3 — Implement

- Reused the original controls::review, its exact case list, verification and producer withdrawal logic with a narrow input profile. Added a validated optional control_policy in the accepted footprint. A revision without pins cannot prove a formal pass. Existing snapshots serialize unchanged when the policy is absent. The Docker build includes the existing reader and its five exact embedded skill digests.
- Added a controls criterion with one control per question, the same pinned documents across formal questions, a 512 KiB bound and optional 16 KiB public-key file. Managed CLI, MCP, installer and Rust guard enforce the matching specialist. Approved source and build, fixture marker and plan pin are required. Results aggregate the signed case decisions and keep missing, failed and skipped cases explicit. An accepted exclusion has a distinct policy_exclusion scope and verified false. Stale manager views retain control citations.
- Built candidate 1.3.12 and added installed tests/controls.py for the foundation cases, omission, exclusion, wrong scope, boundary, conflicting, withdrawal, audit and restart scenarios. No subscriber, live provider or active service test.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness, integrity and policy, independent | Two absent build IDs compared equal. Source-only cases could yield project assurance. | High | Require a real matching build and subject membership for verification. Preserve an explicit no-release exclusion. Added both cases. |
| 2 | Correctness and integrity, independent | Rejected claims could change the projected inventories and case totals. | High | Keep rejection count and issues separate. Only applicable decisions enter current totals. Added valid plus foreign BUILD. |
| 3 | All independent reviewers | A producer withdrawal and an artifact replacement both required reassessment without identifying why. | Medium | Keep separate bounded traces with count, first dependency and check, and a digest of all edges when multiple. Added both cases. |
| 4 | Correctness, independent | All-excluded could appear complete. | Medium | Retain policy receipts. Require explicit applicability review when every selected formal control is excluded, including closure enforcement. |
| 5 | Policy and simplification | Existing role boundaries, single reader and old snapshot identities are preserved. | Info | No duplicate verifier, policy interpreter or exported input. The current project projection accepts only formal evidence fields. |

## Phase 4 — Validate

- Personally ran the workspace `review-controls --fixture --issuer-key PUBLIC` and the installed `managed examine --allow controls --question evidence --input CASES --record ISSUER --authority OWNER --parent HEAD --request-id ID` on the fictional foundation record. Expected a failed sign-out despite a passing summary. SESSION reported sign_out failed, AUDIT verified its three supplied cases and assignment_brief reproduced both citations. Removing issuer_sha256 through a reviewed footprint change marked the first citation stale and returned not_current and unverified on the repeat.
- First fast run flagged redundant visibility in a private workspace module and cargo-machete could not see ring through the shared module path. Moved the import to each crate boundary, simplified the shared visibility, retained the one verifier and reran cargo machete, Clippy, formatting and all 14 selected fast checks successfully. No gate or suppression change.
- Final local ARM64 1.3.12 archive SHA-256 85ab9fd9b85a1cc3e68f8ba572005306e0d3c87c9e541d7ef394458ce9606a32. Verified all package checksums. Installed controls, managed workflow, footprint with original 1.2 upgrade and distribution with synthetic loopback OMP passed. Also exercised the BUILD and ledger regression suites during development. No live application, provider, native AMD64 or public release claim.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.23% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Reproduced the four signed foundation outcomes through the local installed service, including the failed sign-out case. Exercised exclusions, withdrawn trust, mixed claims and restart.
- Submitted AAR-106. Close with the repository pipeline and run the full gate again after archival. The local 1.3.12 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Missing build could appear bound. | Optional JSON values compared equal. | Require an actual accepted build before verification. | Compare signed source-only records and exclusions. |
| 2 | A mismatched claim changed admissible totals. | The projection included rejected checks. | Select the reader's applicable outcomes first. | Include mixed valid and rejected claims. |
| 3 | Reassessment lost the triggering relationship. | The projection dropped lineage maps. | Retain bounded per-control edge references. | Assert the exact recorded dependency and check. |
| 4 | Exclusions could imply completion. | Measuring every question was treated as sufficient. | Surface and enforce an applicability gap. | Exercise all-excluded through the manager. |
