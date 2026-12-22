---
title: Verify upgrades and load the new defensive project kit into ScorchKit-Lab — notes
pipeline_id: d8d0fbf2-fb92-42e5-978a-6ad354709005
---

# Verify upgrades and load the new defensive project kit into ScorchKit-Lab — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. PR-scorchkit-component-agent-guide-001, PR-scorchkit-component-binaries-001 and AAR-117 informed the plan. The previous identity transition exposed a real readback failure. Verify both previous kits and the exact candidate archive. The existing lab has a retained example and no assigned review.
- The operator approved the component work and lab installation, delegated routine decisions and authorized shelving TICKET-114. Proceed with A05 in the single pipeline. Use fictional inputs only and leave existing projects outside the selected lab alone.

## Phase 2 — Design

- Design confirmed under the same delegation. Keep the installation local to the requested lab, use only fictional checks and keep all private identifiers and backups outside the repository. No release publication or deployment to other projects.
- Stage the sealed candidate using the host installer without activation and use a lab-local command. Other projects must retain their launcher and services.
- Verify restored files, cold storage, the original observation and bindings before accepting the transition. An inventory export by itself cannot recover a managed review.
- Run the worker on a fictional assignment in a disposable project. In the lab check the bundled fixture and original citation without opening a fictional assignment. A project-local service check must not pollute retained history or manufacture a release.
- Record version-specific results and commands in docs/planning/COMPONENT-ACCEPTANCE.md and the root README. Keep the archive, digests, backup and local-only activation outside the repository.
- Check the archive, extracted payload, original and current worker results and installed launcher. Rehearse both previous versions on disposable projects and run local integration scenarios. Verify the lab after cold backup, upgrade and restart. Follow both receipt gates.

## Phase 3 — Implement

- Added the versioned qualification and single-project installation guide, and linked it from README.md. Copied the original 1.3.19 archive into private storage, verified its independent digest and internal checksums, and compared the extracted tree to the build. All 23 listed public programs passed on that extraction.
- Used the official staged install without global activation. Verified the existing backup and original storage, stopped only the selected project, checked a cold PostgreSQL 16 backup and the entire stopped folder, and upgraded with the matching native launcher. Added the lab-only command. Verified the original observation and citation, a compiled example report, startup, restart, two healthy services and both image identities.
- No deviation from the delivery plan. No new release, worker grant or example review was invented in the real project. Worker execution and rollback were exercised in private disposable projects. No publisher or model session was used.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness and integrity | Staging depends on an existing installer-managed shared link. A first installation can activate immediately. | Medium | Document the prerequisite and an explicit stop before installation. The selected host had the required link. |
| 2 | Integrity | The general guide includes global activation. | Medium | Specify backup, staged commands, rollback and return by full path for a single project. |
| 3 | Policy and simplification | Compatibility links apply to two of the four images. | Low | Identify runtime and worker explicitly. Native host claims remain limited to the observed checks. |
| 4 | Policy | The design shorthand about digests needed disambiguation. | Low | Only build artifact digests appear in the source guide. Keep project identities, private checksums, backup and lab files outside the repository. |

## Phase 4 — Validate

- Rechecked the lab's local launcher outside the build environment. Its version was 1.3.19, the shared launcher remained 1.2.0 and doctor returned two healthy services on the original storage and two verified idle images. History matched the original record exactly. The old and new container IDs differed after restart and four unrelated running services retained their IDs.
- Ran the installed README scenario in isolated Bash and Zsh homes after inspection. All 30 navigation references passed. Each approved fictional inventory produced the expected receipt and two packages, followed by three open questions and an unchanged brief after restart.
- In the selected project, repeated doctor, test-report example-report, capabilities, history, footprint show and defense-history. Observed the expected report and original citation, unchanged project files and one retained observation, no fabricated assignments or grants and no new worker attempt. Compared every backup checksum again. Left the project running.
- Rehearsed all 23 programs listed in the qualification guide with the exact extracted 1.3.19 build. Fresh install, 1.2.0 rollback, 1.3.16 receipt replay, host isolation, cold backup, staged installation, original files, archive and compiled output checks passed. Verified the four-image manifest and retained the separate fictional receipt.
- just check passed. Run full validation and repeat after archive. No live reviewer turn, external review, native AMD64 qualification, global activation or publication.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.36% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the change log, roadmap, intake and knowledge register. Qualified the extracted candidate, staged the native launcher and verified the existing lab after restart. The original storage, history, operator files and shared launcher stayed intact.
- Submitted AAR-119. Close with the repository pipeline and run the full gate again after archival. The local 1.3.19 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Following the general installer section could change the shared command. | Staging depends on the existing managed link. | Require a managed predecessor, verify staging and preserve the active path. | Exercise the exact launcher selection in the user shell and compare other services. |
