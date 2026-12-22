---
title: Run offline inventory checks and cited reviews independently of OMP — notes
pipeline_id: 9e378602-ba25-4105-89fc-a20b1410b531
---

# Run offline inventory checks and cited reviews independently of OMP — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Reviewed the managed criterion, local MCP architecture and portable installation and distribution notes from 091 and 092. Keep service and host identities separate. Reuse the project citation rules, with measurements separate from conclusions.
- Operator approved the separate headless Kali design with a fixed offline inventory checker, report verification, local Codex MCP access and installation after testing. No OMP dependency, general command interface, network access or changes to running projects.

## Phase 2 — Design

- The operator explicitly approved both plan and design including local installation after tests. Leave 1.2 and all user projects alone. Compile a standalone Rust inspector with the same four parsers and citation logic. Use an immutable Kali Linux base with no additional software suites. Send one bounded input via stdin to the offline inspector. Record only structured aggregates and lifecycle events. Use a separate local launcher to pin the input before the MCP session, assign no command or path parameters to the client, and verify the citation and report before returning it. No model changes, cloud requests or OMP setup.
- Treat selected files as passive input, new report output as local state, and the private local Docker invocation as bounded external execution. Restrict the daemon to a local socket, verify the installed image ID, disallow runtime pulls, drop privileges, mount nothing, restrict CPU, memory, process count, output and duration. Use private no-overwrite output, redacted audit events, no network and no remote targets. Never treat an unverified model reply as evidence.
- File manifest includes integrations/defense (container recipe, narrow build inputs, Rust manifest and lock, checker, launcher, installer, public tests and guide), README.md, SECURITY.md, changelog, roadmap, and pipeline records.
- Regression test plan includes four formats, invalid inputs, report mismatch, review quality gaps, operator-selected file binding, no path arguments in MCP, real Docker flags, an isolated Codex discovery trial, existing example comparison and repeatable local installation. The reported Daybreak access status was not granted. No external submissions.

## Phase 3 — Implement

- Added the independent Rust checker, pinned headless image recipe, private Python install and launcher, example project generator and two public acceptance scripts in integrations/defense. The operator can measure inventory completeness, compare saved output to a fresh measurement, or bind one selected inventory and optional report to stdio MCP. No online operation is available in this service.
- A disposable installation passed both public scripts. The separate Codex CLI app-server with an empty home and no turn discovered and called all three tools. The observed two-component citation matches the lab. Mac reduced debug builds could not load the existing SQLx macro. The 088 notes document the same issue. Repeating the standard gate with default profiles and physical scratch paths.
- The example also generates project-local Codex configuration for the synthetic file. No changes to host account settings, OMP, the previous kit or signed assets.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Independent correctness | An unperformed comparison and a changed report shared an MCP error. Empty inventories were ambiguous in text. | Medium | Added distinct errors, explicit metadata status and comparison cases. |
| 2 | Independent preservation | A refused installation could create a directory below a redirected parent. A later file check was unbounded. | Medium | Check directories in order, bound rechecks to a regular owner-only file, refuse symlinks and create starter files exclusively. |
| 3 | Independent simplification | The MCP handshake could wait indefinitely and input errors looked like Docker failures. | Medium | Bound handshake readiness, use a dedicated input exit code and document each command in help. |
| 4 | Lead security | The Docker client timeout alone did not establish a worker deadline. | Medium | Terminate the Rust worker after a twelve-second receive deadline, check a deliberately held input stream and retain the local CPU and memory restrictions. |
| 5 | Lead data integrity | A comparison can support repeatability only, even with a matching citation. | Low | Verify the entire saved document and state the limit in every review. A mismatched fixture must never return a passing result. |

## Phase 4 — Validate

- Built integrations/defense/Dockerfile on Linux ARM64. Client and image tested using python3 -I integrations/defense/test.py and python3 -I integrations/defense/test_codex.py with the immutable image ID. The latter used Codex CLI 0.179.0 in a fresh home, one synthetic inventory and no model turn. Checked rustfmt and Clippy with warnings denied against the separate locked manifest.
- After both passed, installed the tested build beside 1.2. Ran scorchkit-defense review inventory.json --format cyclone_dx and scorchkit-defense verify inventory.json --format cyclone_dx --report report.json on the new sample.
- Expected two entries, two missing versions and fingerprints, and a reproducible report. Observed all three results and the established e762b537b7eb citation prefix. Codex discovered and successfully invoked inventory_scan, inventory_review and report_verify on the installed example. The other two original project histories matched their pre-install digests.
- Live Docker inspection confirmed Kali Linux, UID 65534, no network or host mounts, read-only root, dropped capabilities, no privilege gains, CPU, memory and PID limits. Holding stdin open ended the worker at its deadline. Negative tests distinguish unavailable operations from edited reports and malformed files.
- Standard just check passed all 14 fast gates using default debug profiles. Run just validate against disposable PostgreSQL 16, the installed browser, matching driver and pinned OMP fixture. The current receipt is required by the pipeline transition.
- The optional Daybreak account check returned not_granted. No provider requests were attempted. This local developer build was tested on ARM64 only.

- The first delivery attempt lacked pg_dump. Built real PostgreSQL 16.16 clients in temporary storage from the verified source archive. The two failing suites passed all five tests with the matching clients. Rerun the unmodified delivery gate.

- The next delivery run had 19 passes. The console requires SCORCHKIT_CHROMEDRIVER when the binary is outside its two standard locations. Supplying the verified matching driver through that variable passed both browser and render rehearsals directly. Retest the entire gate unchanged.

## Phase 5 — Complete

- All 21 validation gates passed in DIFF mode with 64.15% workspace line coverage. The separate defense package passed both public acceptance programs, standalone Clippy and formatting. Its tests are independent of the workspace coverage percentage.
- Updated README, SECURITY, roadmap, changelog and the developer build guide. Local startup requires user trust in the example folder. An isolated Codex profile ignored the per-project server before trust and reported it after trust.
- Submitted AAR-093 with the distinction between an unavailable check and a changed record.
- Archive with the canonical transition, then rerun the full DIFF gate on the resulting tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Ambiguous MCP error | A common reply covered both report drift and unavailable evidence | Distinct fixed outcomes | Verify both changed and malformed inputs in the public workflow. |
| 2 | Install refusal could leave a new directory | Parent ownership was checked after recursion | Check before each step | Include redirected parents in the installation trial. |
