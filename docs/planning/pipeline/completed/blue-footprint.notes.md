---
title: Bind each review to a project, release and deployment — notes
pipeline_id: 007e5507-455a-4923-ac85-90a77daa32da
---

# Bind each review to a project, release and deployment — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Reviewed the constitution, security policy, roadmap, active bulletin index (empty), prior exploration, managed review, project bootstrap and defense records. The project kit already checks volume ownership. Its release labels remain assertions. Preserve those records and add separate relationships with explicit evidence states.
- The owner requested a full inventory, roadmap and final ticket breakdown. Their direction fixes the shared project and Kali architecture. Explicit confirmation of this implementation plan and design remains pending. Only planning artifacts changed.
- Proposed functional rehearsal uses a disposable project, two source components, one build and two deployment revisions. Reopen both snapshots, prove the earlier observations survive and verify that an identically named second project cannot import their authority.
- Baseline only. The existing defense CLI suite, isolated Codex MCP calls and saved-report verification passed on the installed ARM64 image. These do not validate the proposed change.

- 2026-12-22 UTC. The operator requested implementation of B01 through B18, explicitly delegated remaining decisions and requested unattended work. Under that delegation I confirm the B01 plan, REQ-001 through REQ-008 only. This records delegated judgment, with no claim of a second personal review. Keep the product pilot, live model calls, publication and installed projects outside this authorization.
- Preflight confirmed 19 work items with 91 ticket rows plus nine program scenarios. One active pair, six tracked edits and 39 untracked files. No active bulletins. Git reports filemode true on this checkout and no mode changes. The local Docker daemon has the recorded defense image. Doctor needs temporary PostgreSQL for gate 21.
- Recalled the register's ownership, projection validation and functional proof rules, tickets 089 and 093, the exploration ledger and project input contract. Use the project ID plus observation position and citation. A repeated digest or commit label cannot prove a deployment. Preserve the 1.2 layout and rehearse rollback with an actual older CLI in a disposable folder.

## Phase 2 — Design

- 2026-12-22 UTC. I confirm this design under the same delegated authority. Use a strict v1 declaration of at most 16 KiB, up to 32 components, closed field types and optional source, build, deployment, environment and inventory links. Resolve inventory position and citation against the current owner's verified observations. Compare a declared input digest with the measured one. Only this comparison can be corroborated or conflicting. Source and deployment assertions cannot authenticate a producer.
- Keep the domain pure. Bind snapshot identity to project, parent, exact input digest and canonical validated content. Revalidate the chain and references on read. Store up to 128 immutable snapshots in additive PostgreSQL tables. Preview reserves a short-lived random approval tied to the exact proposal. Serialize acceptance, reject stale parents and return the original snapshot on an identical accepted retry. Support private current and historical reads, change comparison and unknown state.
- Effect boundary is the trusted local project operator. Use existing passive regular-file selection, private project lock, checked Docker image, fixed exec transport, authenticated Unix socket, volume and database owner. Validate again inside Rust. Audit fixed operation and outcome only, including denied and interrupted calls. No new scanner, host grants, model, MCP, remote or installed-project change.
- File manifest covers crates/scorchkit-core/src/{lib,footprint}.rs, integrations/project/runtime/src/{main,footprint}.rs, template/.scorchkit/migrate.sql, installer/{__main__,files,containers}.py as needed, package.py, tests/footprint.py, public Rust integration coverage, existing template documentation, project README, security policy, changelog, roadmap, related ticket links, baseline, AAR and knowledge register. Preserve managed layout. Use a distinct local candidate identity to avoid colliding with the immutable 1.2.0 kit.
- Regression plan exercises the eight EARS rows on fictional projects through both CLI and service. Include malformed and duplicate fields, missing and conflicting records, wrong storage, interrupted and expired approvals, competing updates and restart. Compare legacy backup, verified empty-project restore and real 1.2 rollback with the original CLI, then reapply with the same volume. Do not transfer release authority in the v1 inventory backup. Run component suites, inspection, just check and both unmodified delivery gates.

## Phase 3 — Implement

- Implemented the confirmed parser, scoped relationship checks, checksum replay, private read and comparison, transactional preview and acceptance, and additive migration. Added CLI text and JSON, fixed rejection codes, public Rust integration checks and a Compose acceptance program. No changes to signed assets, user profiles or observation storage. The candidate package uses 1.3.0 locally, while the existing operator kit remains 1.2.0. The Rust service retains its separate crate version.
- No new execution surface. The service validates typed requests at the existing private socket, takes one database lock per transaction and stores a digest of the random five-minute preview handle. Duplicate acceptance returns the original result even after a later revision. A legacy inventory backup deliberately carries no release approval.
- Initial ARM64 candidate and manual trial succeeded. A generic Docker error obscured stale or unapproved changes. Added a fixed rejection vocabulary at the service and host boundaries and scheduled a rebuild and rerun. This is within the planned diagnostic and redaction scope.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Data integrity | Restored and older inventories lack independently recorded local collection. | high | Added an occurrence receipt atomically on observation only. Verify the record checksum on read and keep identical imported rows declared. |
| 2 | Correctness | Typed JSON decoding also accepted positional arrays. | medium | Require object shapes in addition to strict typed decoding of original bytes. Added outer and nested array cases. |
| 3 | Security | A busy project lock bypassed the local audit and the initial test discarded engine logs on shutdown. | medium | Audit refusal inside verified local storage. Test held lock and read both engines' logs including positive and negative calls. |
| 4 | Data integrity | A project with only a footprint looked empty to inventory restore. A damaged retry binding could survive readback. | medium | Check the destination under the footprint transaction lock. Bind approval hash, sequence and identity with a separate row checksum. Exercise both cases in disposable databases. |
| 5 | Correctness | The terminal comparison omitted the selected earlier ID. A first retry test reused the competing file. | medium | Show the comparison ID. Require altered bytes to fail and replay the exact original file. Assert the stale denial code. |
| 6 | Simplification | The existing append-only occurrence index and additive migration are sufficient. | low | Kept the old inventory contract and storage. Documented its backup limits and the separate project history. |

## Phase 4 — Validate

- Manual trial on the ARM64 candidate in a fresh private folder. Ran `scorchkit-project init Trial`, `up`, `footprint show`, `observe --format cyclone_dx modules/custom/example-report/fixtures/inventory.json`, `footprint preview release.json --parent initial` and `footprint apply release.json --parent initial --approval "$approval"`. Used winter, rules-1, api and web, build-a, west-1, staging and occurrence 1. The initial read and post-preview read both reported unknown. Applying showed the expected declared build, unknown web source and corroborated local digest for citation e762b537b7eb. `footprint show --text` reproduced both components. Unapproved apply failed and left a failed audit event. Torn down only this trial's disposable storage.
- `python3 -I integrations/defense/test.py "$image"` and `python3 -I integrations/defense/test_codex.py "$image"` passed on the B02 inventory's pinned ARM64 image afa28640dbf9. The real isolated Codex app server called all three existing tools. Replay matched with an incomplete review. This is regression evidence for the independent checker only.
- The first `just check` had 12 passes and two failed gates. Clippy saw an older library during the inspection edits. The temporary PostgreSQL 16.16 installation lacked pgcrypto. Built and installed that extension in scratch from the same verified source and reran the storage integration executable with 21 passes. Both public project footprint integration tests passed. Standalone core and kit runtime Clippy passed with warnings denied on the revised code. Rerun the unmodified full development check.
- Native Apple silicon with a local ARM64 Docker daemon is the scope of this ticket. No native AMD64, live manager, private product, signed distribution or publication claim.

- Rebuilt with `python3 -IB integrations/project/package.py "$WORK/kit94b" --arch arm64`. All package checksums passed. Archive SHA-256 4c43f639b66224c078ebd2850d8aa6f5101feb2c7efdb465b29e9f7cf1d72ba1. This is a private, unsigned test build. Repeated the manual commands from a second new directory. A trailing newline on the file denied acceptance with the fixed approval diagnostic and no data on stdout. Exact original bytes succeeded at revision 303c7628d24b. The private log showed requested, failed, requested, complete. Removed this test's disposable containers and volumes.
- `python3 -B integrations/project/tests/footprint.py "$WORK/kit94b/linux-arm64" "$(command -v scorchkit-project)"` passed all four groups on real Compose services with the installed 1.2.0 CLI. Reproduced original citations through restore, upgraded with unknown release state, and measured identical bytes again. Only the new occurrence could corroborate the digest. Tested altered bytes, malformed declarations, a wrong marker, lock contention, expiry and interruption. Two service clients racing one parent produced one successor. Both snapshots survived rollback and re-upgrade. Stale and exact retry results were distinct. Engine and CLI audit checks passed. A modified stored approval binding failed readback, and a footprint alone prevented inventory restore.

- `python3 -B integrations/project/tests/distribution.py "$WORK/kit94b" --full` passed the installer, four inventory formats, private profile, native OMP and both simulated providers across six roles, report compiler, recovery, rollback, restart and cleanup.
- The second `just check` passed the full Clippy matrix. One team-service listener missed its readiness deadline with TCP PostgreSQL. The failure reproduced outside the gate. Switched only the disposable test database connection to its private Unix socket. Confirmed all three team service cases independently and configured peer authentication for the local account. No test, deadline or gate edits.

- The unmodified `just check` passed all 14 development checks with the private peer-authenticated PostgreSQL 16.16 instance, including all team-service scenarios and the existing console integration. Require `just validate` and its matching DIFF receipt for the next transition.

- First `just validate` passed 19 checks with 64.23% line coverage, including the database, CLI, MCP, OMP and installed reader checks. Browser gates 17 and 18 could not find Chrome using their Linux defaults. Set SCORCHKIT_BROWSER to the native Mac executable alongside the matching SCORCHKIT_CHROMEDRIVER. Ran both `node tests/conversation_workbench_ui.mjs` and `node tests/rustal_console_ui.mjs` in browser and render modes. All four passed. Rerun DIFF unchanged.

## Phase 5 — Complete

- `just validate` passed 21 checks without skips, with 64.23% workspace line coverage. The pipeline verified the current DIFF receipt on the validate transition. Native macOS browser paths, private PostgreSQL 16.16 socket, installed OMP runtime and its pinned license supplied the previously missing prerequisites.
- Updated the operator input and recovery guides, security policy, kit README, change log, roadmap and links, Blue Team baseline and knowledge register. The local 1.3 candidate remains unpublished. A separate 1.2 inventory export carries no release snapshots or measurement receipts.
- Submitted AAR-094 and retained the B02 inventory as historical measurements. Archive via `bash bin/pipeline.sh pass complete`, then repeat `just validate` and verify the receipt before B02.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Original acceptance retry rejected | The test reused the later deployment file | Restore the exact first bytes for the retry | Assert both the denial and successful replay |
| 2 | Database migrations failed | The scratch build lacked pgcrypto | Install the matching extension and use a private peer-authenticated socket | Exercise a real migration before the next development check |
| 3 | Browser gates failed | The Mac binary was outside the default Linux paths | Set the documented browser and driver variables | Exercise both harnesses directly |
