---
title: Record bounded Kali checks in the existing Docker project — notes
pipeline_id: bf7ddb8f-fb0b-49e7-a926-e31dbcf69a63
---

# Record bounded Kali checks in the existing Docker project — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. The existing inventory parser, 093 aggregate profile, 094 measurement origin and 095 shared discovery can be reused. Keep host launch and readback inside one exclusive check. Use a durable start and a separate terminal event so interrupted work is visible. Keep the legacy backup format unchanged.
- Confirmed B03 under the operator’s explicit overnight decision delegation. Carry all 4 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Use a request ID, project, accepted release, policy, operation and operator-selected digests to identify a request. A fresh invocation also binds its live session and image. Write a bounded start before invoking the worker. Store a terminal receipt and any local inventory occurrence in one transaction. Guard replay, recheck file selection and release, refuse invalid or modified outputs and recover orphaned attempts. Return historical provenance when replaying. Never persist raw inputs, reports or paths.
- Reuse the current worker and extract its existing Rust aggregate calculation for independent result checks by the Rust service. Use a fixed dpkg-query invocation in the same no-network, no-mount, immutable image profile and record the measured package database identity separately. Verify its version, license, ID, count and exact result in this ARM64 environment. Passive input, local audit and project storage, bounded external execution. No installations. The operator supplies the grants. Tool arguments remain empty.
- Files include integrations/defense client and Rust source, project Runtime.Dockerfile and its allowlist, package, installer, runtime worker, capability and dispatch modules, additive migration and project public tests. Document the feature, limitations, policy, version, ticket, change log, roadmap and lesson. Keep rollback via the original client and retained volume. The stock inventory export omits worker receipts.
- Compare four formats through CLI, project history and stdio, including repeated requests and intentional copies. Use disposable projects and real worker calls, with controlled test-only interruptions, missing image, malformed response, resource limits and changed input. Inspect the live profile, cleanup, redacted audit and separation of worker data. Test restart and existing clients, independent inspection, development checks and both full delivery gates.

## Phase 3 — Implement

- Changed the shared checker to reuse its existing measurement across the Rust defense executable and the project runtime. The installed image is unchanged. Added a fixed dpkg-query operation, using the original Docker profile and an explicit worker_inventory grant. The verified Linux ARM64 image's dpkg-query 1.23.12 is part of dpkg under GPL-2+ per /usr/share/doc/dpkg/copyright. Independent local readback found 80 installed rows, 2712 bytes and SHA-256 45cf086d1dcd923209b479be324d95bdc1d0c18bb69c89c7b18ba6cc2691d9ad. Record only count, digest, image and citation.
- Added defense-run, defense-history, project MCP receipt metadata and command-specific grants. Each accepted start, refusal or result is bound to a project release, policy, operation, selected digests, image and session. Rust rechecks the application measurement against the selected bytes. The original append path now accepts a transaction for the paired local observation. The worker inventory alone adds no application record. Failed or interrupted requests are distinct from completed ones. Checks use the existing exclusive lock. A 45-second expiry closes orphaned starts on the next worker request. Keep at most 1024 attempts with 64 per page and 512 application observations. CLI ids and in-session RPC retries reuse the original outcome.
- Minor additions within scope include a read-only Snapshot policy accessor, fixed deadline recovery, the shared package identity, and a local Docker test wrapper for controlled failure and running-container inspection. Explicitly separate real observations from fixture failures. Updated the B02 utility assertion to require the new registered dpkg-query adapter while continuing to refuse the raw program name. The local package is 1.3.2.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness, integrity and policy | The runtime accepted partial report documents with matching evidence. | high | Independently reconstruct and require the exact 093 v1 document, including metadata, ordering and newline. Submit a changed review with real evidence directly over the service request interface. |
| 2 | Correctness and integrity | A repeated MCP ID skipped selection validation. | medium | Check files on discovery and replay and invalidate verified readiness on change. Verify no event follows a stale replay. |
| 3 | Integrity | Repeated finish could look fresh, identical denied retries lost the reason and outcome readback lacked shape checks. | medium | Label historical completions, preserve matching denial receipts and verify terminal shape, pinned package proof, observation occurrence and metadata bounds. Exercise retries at the client and service. |
| 4 | Correctness and policy | The host logged a completed CLI request for an unsuccessful check. | medium | Leave the project scope through an incomplete result and return its structured receipt with exit 1. Check the final event on each denial. |
| 5 | Policy | Worker inventory retained unrelated application input digests. | medium | Bind the whole session opaquely but retain only operation-specific input references. Check a mixed session. |
| 6 | Policy and correctness | Direct dpkg-query did not have the checker’s internal deadline. | medium | Verified the installed GNU coreutils timeout 9.12, Debian 9.12-0.3, GPLv3+. Use a fixed eleven seconds plus a one-second kill grace inside the pinned image. Identical listing digest. Assert command and cleanup. |
| 7 | Simplification | Discovery rebuilt the full footprint projection. | low | Reuse the typed current revision and policy lookup under the same lock as dispatch. |

## Phase 4 — Validate

- Built the ARM64 1.3.2 kit with `python3 -IB integrations/project/package.py "$WORK/kit96b" --arch arm64`. Archive SHA-256 fd27c22734e33a040620f6bc7fb52d5aba6c676b517a701e7a10e0d2cb9852d4. Package checksums, runtime and checker formatting, core, runtime and checker Clippy passed with warnings denied. The first build and suite identified a case-sensitive diagnostic in the cleanup test. The corrected test compares the exact container ID in both channels.
- Personal trial in a new Winter project with component web, rules-1 and accepted r1 beginning 3b6f5bea514c. Ran `scorchkit-project defense-run inventory_scan --input modules/custom/example-report/fixtures/inventory.json --format cyclone_dx --allow inventory_scan --request-id "$request"` twice with the same random ID. Observed two packages at position one, citation e762b537b7eb, then replay true with the identical receipt. Ran `defense-run worker_inventory` first without permission and then with `--allow worker_inventory`. The approved check returned 80 on image afa28640dbf9. After `down` and `up`, `defense-history` showed completed, failed for missing_grant and completed. `history` held exactly one application occurrence. Cleaned the trial's disposable services and volume.
- `python3 -Bu integrations/project/tests/worker.py "$kit"` passed. The CLI and raw MCP returned the original citations beginning 57c449c6de2c, 344695d4a5af, 71152dd22326 and e762b537b7eb. Distinct requests produced separate occurrences, retries reused receipts across restart. The fixed worker inventory agreed with a separate count of installed records. A direct engine completion with an altered review was refused. A changed input invalidated the MCP retry. Denials and malformed inputs produced no observations.
- Delayed input held the actual worker open to inspect Docker configuration. Checked the pinned ID, isolated networking, no mounts, no ports, read-only root, nonroot identity, dropped capabilities, privilege restriction, logging, CPU, memory, process limits and auto removal. Required both the missing-object response and an empty successful Docker listing. The package invocation had its separate hard deadline. Simulated missing image, oversized output, altered totals, malformed response and status 137 using a disposable launcher. Terminated only a fixture client. Restart and expiry produced an interrupted attempt. No raw input or oversized log event.
- `integrations/project/tests/capabilities.py` passed including all original Codex app-server calls, reduced grants and invalidation. `integrations/project/tests/footprint.py` passed with the actual installed 1.2.0 CLI. The original `integrations/defense/test.py` and `test_codex.py` passed with the pinned image and an isolated home. Native ARM64 only. Live models, pilot, publication, AMD64 and genuine host resource exhaustion remain unclaimed. The test controlled the process exit code and independently verified the real limits.
- `just check` passed all 14 development checks.

- The full distribution rehearsal passed using the private ARM64 candidate, both simulated providers with native OMP, all six original reviewer roles, two independent projects, report compilation and limits, recovery, rollback and cleanup.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.23% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Validated all four formats, independent worker counts and recovery after interruption on Linux ARM64.
- Submitted AAR-096. Close with the repository pipeline and run the full gate again after archival. The local 1.3.2 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Initial runtime compilation rejected private policy field access | The snapshot keeps its declaration private | Add one read-only policy accessor | Use the typed current projection for both paths |
| 2 | The live worker cleanup assertion failed despite an empty Docker listing | This CLI returns the missing-object message in lowercase | Check the exact ID in both Docker inspect and docker ps -a | Require a successful empty listing as well as a missing-object response |
| 3 | Full-report validation and the package deadline were host-dependent | A transport check alone covered the new path | Add Rust document verification and an in-image deadline | Use direct request tests plus a real package worker |
