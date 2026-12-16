---
title: Extend managed inventory review and isolate the local client — notes
pipeline_id: 3246a719-bbe5-4095-927e-f959eb5cacad
---

# Extend managed inventory review and isolate the local client — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Recalled the 036 permission rule, the 037 criterion,
  replay and evidence limits, the team lease and the independent proof rule.
  The 037 delivery was verified on staging and committed locally at f95e821.
- The owner explicitly authorized continuing steps 1–4 on December 16 and
  selected a local Rust and npm project. Limit the trial to read-only local dependency inventory.
  The project has a Rust lockfile and two separate npm lockfiles. Independent
  counts before the exercise were 373, 67 and 5 entries respectively.
- Operator confirmation is the request to complete all four steps. Preserve
  existing gates and keep the target and deployment private.

## Phase 2 — Design

- The first trial used a disposable cell. The existing Cargo reader returned
  373 entries at r5. An independent read-only token reopened the same history.
  The two npm inputs motivate a source module counting installed paths. Add a
  separate SPDX JSON module for supplied bill-of-material package rows.
- Keep prior IDs, criteria, labels and input retention semantics. Share the
  catalog across core modules and the team service. Require the original passive
  source scope for npm and passive local state for SPDX. Preserve provenance
  and the SHA-256 binding. No subprocess or new data access in a parser.
- Add an optional exact module pin for managed stdio, in addition to name and
  digest. Check the opening action on resume and use the pin in discovery.
  Deploy the broker behind a private systemd Unix socket, a single local
  database and separate client root. Run a fixed client with a preconnected
  stream, no ambient credentials, network, shell or writable host paths.
  This deployment is Linux-specific and opt-in. Other hosts retain stdio.
- Manifest covers core review types, team inventory, MCP and CLI binding,
  workflow skill, team integration tests, systemd profiles, an isolated
  client fixture, deployment instructions and beta documentation.
- Tests exercise valid, malformed, empty and ambiguous records, denied grants,
  pin enforcement on open and restore, old replay, browser and CLI output,
  a local systemd trial, and independent readback on real retained inputs.
  The owner authorized delivery of the four agreed steps with that project.

## Phase 3 — Implement

- The core inventory list now binds criteria and capabilities for Cargo,
  npm, CycloneDX and SPDX. Passive npm input is a source review. Count
  paths under node_modules, including nested and linked entries. Never
  resolve a supplied path. Require named JSON records, reject duplicate
  paths and SPDX IDs, and keep imported origin separate from observations.
- The CLI and MCP broker accept a single module pin. Bind it to the opening
  action on new and existing reviews. The catalog shows grant-filtered
  examples. Cap the input frame at 64 KiB before JSON decoding and retain
  the existing, smaller nested request limit. Updated the review skill.
- The team suite now exercises a separate pair of cells for inventory tests
  under the original quotas. Verified npm v2/v3 and SPDX JSON 2.2/2.3,
  explicit empty lists, missing evidence, invalid shapes, duplicate IDs
  and paths, role and module denials, the saved outcome and HTML labels.
- Added a fixed MCP reference client in the existing MCP crate to run the
  loop inside the deployment without any external model or shell. Use a
  three-unit Linux systemd profile, a private socket, an isolated single
  executable and a separate deployment check. No change to the normal MCP
  server, database schema, test thresholds or execution adapters.
- Live deployment rehearsal exposed two details. Paths in the isolated root
  need the plus prefix and the runtime directory must be explicitly read-only.
  The unit manager must use the same socket file on input and output.
  The broker needs the Linux protected openat2 operation, which the generic
  set-ID restriction blocked. Kept no-follow reads unchanged. Deny permission
  changes explicitly in the broker, with an executable allowlist, no new
  privileges and a separate stricter client filter. The actual protected
  read passed. A direct probe also found and verified the corrected runtime
  directory write denial. No test assertion or quality gate was removed.
- Added the [deployment instructions](../../../guide/isolated-review.md).
  The supervised profile is opt-in. The host must supply a dedicated account,
  a local PostgreSQL database, private configuration and a prepared input.
  Application data, trial digests and private exports stay outside Git.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | A root and workspace definitions inflate the npm count. Links and nested copies represent real installation paths. | High | Count only named installation paths, including scoped and linked records. Verified four paths in a mixed fixture and an empty root. Keep per-file totals separate. |
| 2 | Data integrity | Generic maps collapse duplicate paths. Positional arrays can deserialize as named records. A repeated SPDX ID cannot support an independent count. | High | Check map entries before insertion, require named JSON objects and unique package identifiers. All negative fixtures produced an explicit gap and could not close successfully. |
| 3 | Security | Hiding modules in a catalog cannot enforce the pin. An old name can exist under another module. | High | Check both the proposed opening and the stored opening at the service boundary. Tested denied initial and resumed requests and permission loss after restart. |
| 4 | Security | Isolation settings can leave process information or the runtime directory accessible. An overbroad syscall block also prevented legitimate reads. | High | Mask paths relative to the client root, make its runtime read-only, deny new file opens and sockets, keep the no-follow broker read and verify both sides with live units. A reader completed a valid request after the 64 KiB envelope denial. |
| 5 | Simplification | A second parser or shell launcher in the client would give two components authority over evidence. | Medium | The static reference client handles only the catalog and transitions. Reuse the existing reader and lease for export. Tested identical retries and an unmet outcome. |

Inspection used separate correctness, authorization, integrity and simplification
passes. No additional scanner privilege was introduced. The deployment contract
covers the isolated unit only. An unrelated host process is outside its scope.

## Phase 4 — Validate

- Command and inputs. The operator approved the local product inventory.
  Read the three unmodified lockfiles at one checkout. Compare SHA-256 with
  each encrypted report ID. Run `scorchkit --config review.toml review NAME
  --managed DIGEST --module MODULE` with a dedicated operator token via
  environment and drive the public MCP tools from a separate stdio client.
  Request collection early, then select, collect, assess and close. Restart
  with an independent reader binding, read r5 and compare CLI and HTTP HTML.
- Independently counted 373 package sections in Cargo.lock, 67 installation
  entries in the root npm lockfile and 5 in the separate browser lockfile.
  All three matched. Each denied step preserved the parent and each result
  had a citation. Kept private offline exports separate from source control.
  No installation, build, remote access or target changes. Verified original
  digests after the trial. The three counts are independent.
- Built the static MCP example with `cargo rustc --locked -p scorchkit-mcp
  --example inventory-client -- -C target-feature=+crt-static -C strip=symbols`
  and the isolation probe as described in the deployment guide. Ran temporary
  copies of the supplied units in an aarch64 Ubuntu 24.04 guest (systemd 255)
  with private paths and the guest build account as broker. The client ran
  as a separate dynamic user. Used `systemctl start --wait sk38-client.service`
  in the final exercise. Verified the private directory and socket modes,
  rejected access from the unprivileged build account and inspected exit status.
- In fresh cells the isolated reference client repeated all three counts
  with the same citations. A repeated root npm invocation returned the same
  five events and unchanged revision. A fresh reader confirmed the pinned
  revision and an allowed-action list containing only show. Separately verified
  an imported two-package SPDX document and an incompatible synthetic input
  that closed unmet without a citation.
- The isolation probe exited 0 after testing filesystem, environment,
  network and process denials, a rejected oversized envelope, name confinement
  and an authenticated read. Observed the expected 65,536-byte line limit.
  Removed temporary units, client roots, encrypted inputs, keys and disposable
  databases. Verified zero trial databases remaining. The system profile
  requires separate provisioning on an intended deployment host.
- Focused strict lint and the two managed integration scenarios passed.
  `just check` returned 1 with 12 checks passed. The offline worker could
  not fetch advisories in Audit or Deny. Fast mode omits coverage, browser,
  render, CSS, PostgreSQL and CLI/MCP. The integration stage passed 458 tests
  with six existing optional live or external runtime checks ignored.
  Use the documented `scorchkit-validate` launcher for `just validate`
  with verified registry and advisory snapshots and the original thresholds.

## Phase 5 — Complete

The pre-archive DIFF validation exited 0 with 20 checks passed, none failed
or skipped. Workspace coverage was 39,140 of 62,588 lines (62.54%).
Cargo Audit and Deny passed with the launcher's verified snapshots. Verified
the receipt on both guest and Mac before the completion transition.
Worktree SHA-256 `8da7a0a5b180e6433bbf2e4f2ab663e458f9bbb3c292eda47f84f51517233197`.

Updated the guides, skill, team architecture, security boundary, README,
roadmap and changelog. Submitted AAR-038 on 2026-12-16 with effectiveness 4.
Archive both pipeline artifacts and close TICKET-038 through the pipeline
command. Rerun the identical delivery gate after archival. This record
describes local beta readiness only. No host service was left installed.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Client could see its process environment path and write under the runtime directory | Unit paths did not apply inside the private root | Mask paths in the root, make the runtime read-only and deny filesystem calls | Run the isolated probe |
| 2 | Broker could not reopen encrypted input | Generic syscall restrictions blocked the protected open | Keep no-follow and forbid permission changes separately | Verify the pinned result from the isolated reader |
| 3 | Fast advisory fetch failed | The development worker has no external DNS | Run the documented verified snapshot launcher | Record fast and delivery results separately |
