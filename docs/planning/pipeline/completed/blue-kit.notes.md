---
title: Package a single project with safe upgrades and recovery — notes
pipeline_id: 8da1098c-1420-4cae-8f79-e8bf352ad903
---

# Package a single project with safe upgrades and recovery — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the offline installer, signed channel selection, upgrade handler, original layout test, compose isolation, B03 worker proof, B05 host evidence and the 1.2 compatibility rehearsal. Existing rollback depends on exact managed paths and a retained private volume. Keep the signed online release unchanged and the local candidate separately identified. Reuse the installed worker by content ID.
- Confirmed B16 under the operator’s explicit overnight decision delegation. Carry all 5 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Update integrations/project/package.py, install.py, installer files, managed template guidance and project tests. Use the same worker.id in the immutable package and the runtime. Preserve the existing managed path set and 1.2 database. Verify the local archive manifest signature with the system verifier, exact image IDs and native platform before startup or upgrade. Preflight storage and handle interrupted replacements and SQL migration retries under existing locks. Expose create and doctor without requiring OMP, distinguish client discovery from observed operations and require the service independently. Rehearse real 1.2 backup, fresh import, custom content, conflicts, unavailable storage, signed payload checks, interrupted migration, host clients and rollback in disposable homes. Keep the original executable, complete kit, project path and records for rollback. No publication or real upgrades.

## Phase 3 — Implement

- Packaged the existing pinned Kali worker with the three project images in a local, native ARM64-only 1.3.16 build. Added a disposable per-build seal, independent archive verification instructions and verification during install and launch. The signer is unqualified for publication.
- Added create with CLI-first handoff and doctor with separate prior host observations. All public operations continue to use the same service and project lock. Added preflight of original storage, stopped project, platform, signed kit and image identities. Bound a retry journal to the previous lock, identity, target and direction. Preserved the managed path set, original database and inventory-only backup contract.
- Added project tests/kit.py using a clean profile, genuine 1.2 command and disposable volumes. Extended distribution and capabilities tests, kept the damaged kit refusal and exercised missing runtime qualification separately. Updated setup and recovery guides. Initial distribution, restart, host, missing worker, migration interruption and compatibility rehearsals passed. Extended recovery coverage to mixed previous and target files.
- No signed channel changes or host account setup. No architecture claim beyond the available native worker. A host selection is a handoff only.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness, policy, integrity | The old distribution fixture still expected explicit cross-platform activation. | High | Fixed. Both switch attempts now preserve the old link. A distinct same-platform fixture exercises successful activation. |
| 2 | Correctness and simplification | Doctor wrote cached context before confirming the installed images. | Medium | Fixed. Preflight precedes status. A stale worker must leave the context inode intact. |
| 3 | Policy, correctness, integrity | Activation could precede detection of a conflicting Docker tag. | High | Fixed. Check existing native tag identities from the verified manifest before switching. Verified local archives supply absent images. Rehearse conflicts with and without an existing command. |
| 4 | Integrity | An edit during the image load could be overwritten. | High | Fixed. Recheck the lock and files after preflight and at replacement, and preserve edits during rollback. Inject an edit while inspecting the worker. |
| 5 | Integrity | An interrupted hard-link write could leave a journal that could never be resumed. | High | Fixed. Atomic replacement under the project lock and directory synchronization. Rehearse a mixed tree and refuse conflicting edits and wrong operation. |
| 6 | Policy | Sharing an assignment across host probes did not demonstrate separate principals. The policy introduction described both architectures together. | Medium | Fixed. Use distinct BUILD seats, assert manager-only audit denials, shared head and one receipt. Separate native candidate scope from signed 1.2. |

## Phase 4 — Validate

- Installed the checksummed offline ARM64 archive in a temporary home with no provider keys, OMP, tmux, Rust or core checkout on the user path. Personally used `scorchkit-project create Manual --host cli`, `managed example` preview and approval, `managed brief`, then `managed step` for inventory with the plan parent, request ID, explicit inventory_scan grant and shipped CycloneDX. Submitted the returned request and citation. Expected one two-package result, a closure refusal and three unanswered controls.
- Observed 1.3.16 with four pinned images, four initial questions, two entries with citation `e762b537b7eb48b28fda30b8982f9de09a75238580b16097714d18575de81230`, audited requirements_unmet and identical brief after down/up. Tenant, session and audit remained open with an operator handoff. The exact private archive SHA-256 is `6027dd80e4d2b822532a3761d1f6c4c8c471afd94df3286004ad23677c7b38b8`. Verified every retained member against the tested payload.
- Ran runtime formatting and Clippy, core Clippy and `just check` (14 fast checks, seven deferred). Ran `tests/distribution.py --full`, `tests/kit.py` against the genuine 1.2 command, `tests/managed_hosts.py` and `tests/capabilities.py` against this kit. Rechecked all four images, the real offline worker load and 80 packages, platform and stale-image refusals, preservation of the active link, a write-limit failure, intervening edits, mixed-file recovery, uncommitted SQL rollback, original volume, custom module, fresh import and legacy citation. The earlier full footprint rehearsal also passed on this release line.
- The host test initially looked for private work in unbound history. Corrected it to require an empty public history, a single matching manager receipt, one shared attempt and distinct principals. Claude connected, OMP discovered tools, Codex called status, check and submit, and direct CLI enforced the same protected closure rule. The OMP conversation used loopback fixtures only. No AMD64, live provider, hook trust, publisher authority, real project or disk exhaustion claim. Full DIFF receipt required before completing.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.22% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Installed the local ARM64 bundle in an isolated profile and exercised compatible upgrade, rollback, interrupted recovery and a separate inventory import.
- Submitted AAR-110. Close with the repository pipeline and run the full gate again after archival. The local 1.3.16 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Activation could precede local image rejection. | Checking archive checksums alone left existing engine tags unchecked. | Inspect installed tags before activating and check again on startup. | Preserve the prior executable on any mandatory prerequisite mismatch. |
| 2 | Edits during preflight could be lost or an interrupted journal could be unusable. | Checks preceded lengthy image loads and exclusive hard links have two names temporarily. | Recheck and publish a private atomic transition record under the lock. | Exercise intervening edits, mixed files and interrupted SQL with a real old kit. |
