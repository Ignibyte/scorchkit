---
title: Install and recover a signed local OMP reader on Apple silicon — notes
pipeline_id: 46cd1e86-9b33-4d56-9c21-d550e274eb2f
---

# Install and recover a signed local OMP reader on Apple silicon — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Exercise the installed terminal in separate project locations. Check actual role bytes and application identity together. Verify the native executable format and architecture. Verify the previous release immediately before switching back.
- The approved saved-review delivery plan includes native packaging, reversible installation and recovery. The workflow stays local with a separate decision on public distribution.

## Phase 2 — Design

- Use the publisher toolchain for the signed candidate. A native installer verifies the exact payload with CryptoKit, stages a complete version and switches only recognized command paths. The saved-reader host uses private enrollment, the existing native chat launcher only for unrelated locations and a new explicitly provisioned Keychain service. Protect the previous launcher and leave history outside the version tree.
- Files include integrations/reader, the Apple silicon gate and workflow, README, docs/guide/reader.md and packaging guide, SECURITY.md and roadmap, changelog and planning records.
- Test a packaged fresh home and a previous chat command with real zsh and OMP. Confirm stage and rollback, signature and file rejection, retained evidence, interrupted preparation and reinstall. Run just check and the complete gate twice.

## Phase 3 — Implement

- Added an offline publisher and native installer for Apple silicon with a separate Ed25519 verification key. Staged files, active link, previous launcher, enrollment, zsh discovery, credential and diagnostics are distinct. Gate 23 and the hosted Apple silicon job now exercise interactive installation, changed payloads, forced interruption, older commands and retained state.
- The candidate contains a checked copy of the upstream license. Qualification uses isolated homes and a native stand-in for an existing chat launcher. Real user provisioning and signed-candidate acceptance are deferred to the final application. No product tag or notarization claim.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Repeated rollback could alternate between releases. Startup checks missed relative paths, a redirected profile and the reopened sample. | High | Keep prior ancestry on rollback, reject ambiguous shell paths and exercise A to B to C, two rollbacks and two fresh OMP restarts. |
| 2 | Data integrity | An interrupted first registration or removal could strand command links. A changed inactive package could stop restoration. | High | Journal the changes, recheck the exact managed links and restore only matching entries. Preserve damaged version folders for inspection. Added precise interrupted-state fixtures and a genuine forced termination during copying. |
| 3 | Security | The chat fallback could inherit the review umask. The operator needs to know which program owns permissions. A local key read is separate from a reply. | Medium | Restore inherited umask before exec, limit fallback to bare omp outside enrolled locations and label Keychain reads as local only. Verify the wrong host is rejected. |
| 4 | Simplicity | The setup path unnecessarily loaded the credential twice. Fresh and upgrade fixture outcomes needed explicit scope. | Low | Read back once. Explain the native stand-in, isolated homes, reader pin changes and distinct final acceptance requirements. |

## Phase 4 — Validate

- Built with python3 -I integrations/reader/package.py and independently verified 17 signed files using the Swift installer. Ran integrations/reader/test.py and test_package.py on macOS arm64, verified shell discovery and manually opened omp sample in a fresh terminal. Asked which review was active, selected A, uninstalled and reinstalled.
- The sample opened on B with two open cases. The new zsh account and prior native stand-in retained their distinct command behavior. Wrong key, license inventory changes, bad roles, wrong binary, staged file changes and untrusted commands were withheld. A killed staging process and persisted registration and removal fixtures recovered. Two rollbacks and both interactive restarts preserved the selected report.
- The 14 development checks passed. Gate 23 now includes the original rehearsal, signed packages, fresh shell discovery, interrupted install, restart and recovery checks.
- The seven fast skips are required in delivery. These are isolated home directories on the same machine. No public distribution, Apple notarization, actual owner migration or real credential setup is claimed at this stage.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.15% line coverage. The transition checked the receipt.
- Updated the README, Mac setup and reader guides, development requirements, security boundaries and roadmap. Submitted AAR-075.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Interrupting initial activation could leave incomplete links. A changed pending version could block recovery of the old command. Repeated rollback could bring back the very version just removed. | Preparation, first registration, later upgrades and uninstall each change different files. | Interrupt a copy, rehearse partial link and removal states, roll back twice, then reopen the actual sample. Restore only commands whose ownership is established. | PR-scorchkit-reader-package-001 |
