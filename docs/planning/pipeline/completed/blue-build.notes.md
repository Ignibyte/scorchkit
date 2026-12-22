---
title: Explain package metadata gaps and verify build identity — notes
pipeline_id: eaeb1721-ceb6-4d71-a459-1d34c0e093b1
---

# Explain package metadata gaps and verify build identity — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the B05 and B04A cases, inventory parser, defense measurement, saved control input matcher and issuer verification, producer policy, BUILD instructions, footprint and review evidence architecture. The existing recorded 606-entry example provides a count target. Reproduce it with fictional names. Reuse the inventory measurement and extract the existing Ed25519 verifier without changing its behavior. The source revision comes from the approved subject in the accepted snapshot.
- Confirmed B06 under the operator’s explicit overnight decision delegation. Carry all 4 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Add a typed build criterion to the release plan and one transaction-bound local examination action in the managed Rust service. The operator pins the input, optional workspace manifest and optional signed record by digest and selects the issuer digest independently. Require an assigned manager or BUILD role, exact scope, dependencies, deadline and shared attempt before accepting work. Reuse the count and metadata readers. Preserve aggregate results for incomplete evidence, and expose only an authenticated binding as proof. Preserve each original occurrence.
- Extract the existing issuer helpers to a shared Rust source file used by the control reader and project runtime with its existing ring dependency. Update the Docker source allowlist, runtime manifest and lock, plan, ledger, footprint, managed policy, brief, installer and public tests. Bounded local regular-file reads only. Limit inventory to 1 MiB, workspace to 128 KiB, build statement to 16 KiB, and keep the existing service frame, event, time and output bounds. No scripts, package tools, filesystem traversal, remote effects, provider calls or new worker program. Preserve the legacy CLI, role instructions and existing release identities. Use a disposable project and retain original storage on rollback. An earlier runtime cannot resume new criteria.
- Include an offline public fixture with 606 rows and 589 declared checksums, 17 exact matches, ambiguous and sourced cases, missing evidence, other formats, independent issuer, wrong build, input mismatch, grants, retries, interruption, restart and privacy checks in CLI and actual MCP. Inspect independently, update docs and policy at completion, run component suites, development and both delivery gates.

## Phase 3 — Implement

- Extracted the existing ring-based offline public-key and signature checks to `src/controls/issuer.rs`, reusing them from the control reader and project runtime. Reused the exact inventory reader and field-presence logic. No signing or additional package execution in the kit. Only the test harness creates an ephemeral Node fixture issuer.
- Extended the runtime source allowlist, one lockfile dependency edge, current footprint lookup, review plan criterion, ledger examination and managed policy. A successful local examination is one bounded, atomic decision. The current scope, limits, pinned inputs and role are rechecked, and the private occurrence retains the measurement and separate binding verdict. Unresolved evidence stays open and the count is unchanged. Added managed examine, scoped MCP, discovery, manager projection and the public build integration harness. Runtime formatting, clippy and native kit checksums passed.
- Use a selected typed workspace manifest rather than running any package manager or reading a directory. An exact unique name and version with no source and a matching declared source revision can explain a local absence. Package contents remain unverified. The independent build record signs the exact project, accepted revision, policy, subject, release, build, source and inventory digest.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness, integrity and policy | A missing-version placeholder in both files could explain an exception or allow a signed record to count as complete. | high | Reuse the original presence rule for names and versions. Count missing versions separately. Preserve open coverage if versions, fingerprints or actual entries are absent. |
| 2 | Correctness and integrity | A malformed Cargo source could discard a valid field measurement. | high | Record a bounded invalid-source comparison with original aggregates and an open decision. |
| 3 | Correctness | A valid independent statement could contradict the accepted build inventory. | high | Check the snapshot link and the declared build inventory against the pinned bytes. Keep the verified statement visible alongside unresolved conflicting inventory. |
| 4 | Data integrity | A full worker history blocked a local comparison that only needs the review event log. | medium | Restrict that capacity check to worker questions. Preserve all review and grant limits and test a full legacy history. |
| 5 | Policy and correctness | Inventory scan could be advertised for a BUILD question with the same digest. | medium | Restrict scan discovery to inventory-count criteria and require the exact examination profile for BUILD. |
| 6 | Simplification | The project manager guide described only a worker count reply. | low | Name the assigned examination tool and require refreshing the brief and comparing its private receipt before submission. |
| 7 | Lead | The shared verifier used broader visibility than necessary and an external path hid ring usage from dependency inventory. | medium | Import the signature module explicitly in each owning crate. Use parent visibility, preserving the original verifier without new lint exceptions. |

## Phase 4 — Validate

- Built local candidate 1.3.6 on ARM64 with `python3 -IB integrations/project/package.py "$WORK/kit100c" --arch arm64`. Installer SHA-256 `bdcbb77aeb9b20196effb3aaf45b1ec60536bd57ee750484ffb15626aff485be`. Verified the payload checksums. The shared verifier uses existing ring 0.17 and the current lock. No runtime signing, build script, provider or network access was added.
- Personally launched an empty fictional project with a web source and release build, previewed and accepted the snapshot, opened two plans and ran `managed examine --allow build --question evidence` with the selected lockfile and workspace. With and without the independently signed statement, observed 606 packages, 606 declared versions, 589 checksum fields, 17 exact local matches and zero missing registry checksums. Original citation `0aae5b55813f324df5f31e3eed6bc9d8c33b1ea1bedc9187555c6388ca516316` was unchanged. Expected and observed missing provenance with an open question, then a verified binding with citation `d966388809733b1c4cdcf7d0e49f8860219328301ccec11e37df37b156799e6e`. Direct MCP read the same assessments after CLI actions. Both had zero calls remaining and denied premature closure. Only the authenticated statement led to a receipt submission handoff.
- Ran `python3 -Bu integrations/project/tests/build.py "$kit"`. Real assigned stdio discovery, interruption before dispatch, wrong grant, changed bytes, CLI retry, sibling isolation, restart, canary-free audit, malformed source, absent versions, ambiguous names, source and revision mismatches, missing workspace, three other inventory formats, wrong issuer and wrong-build or wrong-inventory statements passed. The full 512-row legacy history did not block a local examination and the conflicting footprint kept the decision open despite the valid statement.
- The first development gate reported overly broad helper visibility and missed cross-crate ring use. After source fixes, runtime and root formatting and clippy, dependency inventory and all 14 fast checks passed. Reran the manager (two native Codex clients), assignment, ledger, standalone worker and Codex, and full distribution suites successfully. No live provider, production assessment, new Kali tool, native AMD64 or release claim.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.23% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Verified a fictional 606-entry lockfile with 589 checksum fields and 17 local matches through scoped CLI and MCP.
- Submitted AAR-100. Close with the repository pipeline and run the full gate again after archival. The local 1.3.6 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A placeholder appeared to explain a missing checksum. | String equality alone did not imply a present version. | Use shared field presence checks and expose missing versions. | Sign an example with matching placeholders and require open coverage. |
| 2 | The initial missing-grant test expected a service refusal instead of the argument parser exit. | Required flags are checked before dispatch. | Assert the exact usage exit, empty stdout and no private label. | Distinguish launch refusal from a recorded service action. |
| 3 | The first fast gate flagged visibility and dependency discovery. | Extracted helpers were shared by path across two crates. | Resolve the existing signature module in each crate with parent visibility. | Run both manifests and the workspace dependency inventory. |
