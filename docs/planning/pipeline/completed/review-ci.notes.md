---
title: Restore the native CI checks required for the saved review application — notes
pipeline_id: 4efb0b5d-4a2a-425c-ae96-e0627d8c3e3b
---

# Restore the native CI checks required for the saved review application — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Keep platform-specific runtime verification on native runners. Select the toolchain for each build explicitly. Keep the intentional database failure and verify the committed marker. Run Cargo commands sequentially.
- The operator approved proceeding with the full saved-review delivery plan. Section 08 explicitly requests the five hosted checks be repaired.

## Phase 2 — Design

- Use matching clients on the database jobs and Rust 1.100.0 only for cargo-machete 0.10.1. Remove empty platform stubs without dropping any directory, file or mode checks. Keep native coverage. No release or runtime policy change.
- Files include .github/workflows/ci.yml, CI preparation scripts, src/extension/lifecycle.rs, src/team/object_store.rs and docs/guide/development.md, changelog and planning records.
- Check the original job evidence, exercise the exact tool locally, run PostgreSQL restore with the full delivery checks before and after archive and monitor the authorized push.

## Phase 3 — Implement

- Pinned CI-only tool compilation and matching PostgreSQL client checks in bin/ci-tools.sh. Used the setup from the existing four jobs and preserved all nine checks. Narrowed inactive Windows code at the Unix file mode checks and simplified directory creation. Documented the tool versions.
- No changes to product permissions or the release compiler. The actual GitHub-hosted result will be recorded after the commit and push. The new script is for the CI build environment only.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Both tool jobs and both database jobs have the new setup steps. Runner availability remains a separate observation. | Info | Keep all nine jobs and require native CI on the delivered commit. |
| 2 | Security | The new build tools need no broader GitHub permission. Windows warnings remain errors. | Info | Kept contents read and the Clippy policy unchanged. |
| 3 | Data integrity | PostgreSQL clients now match both services. Unix ownership and mode checks remain present. Windows only loses no-ops. | Info | Preserve the original snapshot and restore checks. Verify all three programs and the installed client versions. |
| 4 | Simplicity | The shared script and guide agree on compiler and client versions. | Info | Keep a single CI helper with separate commands for the two prerequisites. No product default changed. |

## Phase 4 — Validate

- Installed cargo-machete 0.10.1 with cargo +1.100.0 install --locked in a fresh private root. Ran bash bin/ci-tools.sh machete there and cargo machete. Checked pg_dump, pg_restore and psql in postgres:16-alpine. Ran the extension_contract, team_service and team_recovery integration binaries, followed by just check.
- The tool compiled, reported 0.10.1 and found no unused dependencies. Product rustc remained 1.96.0. All three clients reported 16.16. The local checks passed. A parsed workflow showed both tool setup steps and both database steps before the expected consumers.
- The fast gate passed all 14 checks. Each full run includes migrated PostgreSQL, the upgrade rehearsal against separate disposable databases and the installed OMP checks.
- Fast mode defers seven delivery-only gates. macOS cannot demonstrate native Windows or hosted Linux execution. The hosted jobs on the authorized push are required separately at release acceptance.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.14% line coverage. The transition checked the receipt.
- Updated the development guide with the CI versions and restore requirements. Submitted AAR-074.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | The previous hosted tests stopped at a PostgreSQL restore setting the server did not know. Two other jobs could not build the dependency checker, and Windows rejected six warnings. | A tool installed by the runner can change even while the service and the source tree stay fixed. | Verify backup client major versions at the job boundary and build a newer checker with an explicitly selected compiler independent of the product. | PR-scorchkit-review-ci-001 |
