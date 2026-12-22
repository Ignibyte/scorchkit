---
title: Show which defensive checks are callable in this project — notes
pipeline_id: 981d2173-9f9a-4c03-91b2-7a7af4201f4c
---

# Show which defensive checks are callable in this project — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. The B01 post-archive DIFF receipt matched the current worktree before creation. Reviewed the registry, 093 and 094 notes, the checker and host readiness. The installed 093 image ran the four-format suite and a real isolated Codex app-server client on the fictional CycloneDX example. The project service already validates its volume and retained release. Reuse the same transport and typed checker.
- Under the operator’s explicit unattended delegation I confirm B02, all four intake requirements. Expose live session readiness for the existing calls. Leave persistence of calls and the worker package operation for B03. Keep installed commands and signed kits unchanged.

## Phase 2 — Design

- Design confirmed under the operator’s decision delegation. Add project capabilities and defense-mcp entry points. Reuse the existing bounded stdio dispatcher with a session adapter. The read-only discovery response and report share one tool list. Reuse the three worker operations unchanged. No separate worker, model calls or user installation. Report activity only after a call succeeds in the bound session.
- Use the current verified footprint, operator-selected immutable file bytes, explicit operation subset, session nonce, verified image and policy revision in a Rust decision. Readiness has no independent grant authority. Recheck before and after each call and invalidate stale contexts. Report unavailable inputs, worker, project service or grant. Keep packaged utilities outside tool selection. No client file, command, image, provider or grant parameters.
- File manifest covers the Rust capability contract, integrations/project/runtime/src dispatch and footprint read, project package, installer session and commands, integrations/defense/defense.py, project public acceptance script and existing operator docs. Update SECURITY, changelog, roadmap and ticket knowledge. Passive selected files and metadata, local project audit and existing fixed Docker inspection and worker calls only. Keep the original signed kit intact. Roll back with the previous kit and retained volume.
- Compare actual discovery with two and three tools, independently remove grants, worker, report and inventory, check package-only and host-only names, rerun the original checker suites and use two sessions plus a changed release. Assert failed calls never acquire a successful receipt. Exercise native Codex with no model, raw stdio and a provider-free CLI on fictional inputs. Run the component checks, independent inspection, development check and both delivery gates.

## Phase 3 — Implement

- Introduced a typed project catalog in the Rust project runtime. Reused the existing private socket, validated footprint chain and registered inventory types. The packaged client and runtime share an immutable worker ID. The ARM64 kit 1.3.1 includes the existing defense client with a project adapter. It checks prerequisites at startup, discovery, before the worker and after the worker. Only successful calls under one live binding produce a last-run citation. CLI eligibility, observed advertisement and verification are separate.
- Exercise the two interfaces with integrations/project/tests/capabilities.py. Reuse the installed checker's public scan to make a reference report. Verify with the same isolated Codex client as 093. The first attempt showed concurrent app-server discovery competing for the project lock. Added shared locks for read-only discovery and bounded lock acquisition for new operations in installer/files.py. All mutations retain exclusive locks. New project service calls resolve a trusted Docker executable before inspecting context. The existing CLI and pinned image remain installed unchanged.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness, security and integrity | Absent selected files prevented the catalog from starting. | medium | Translate only file-not-found to the appropriate missing prerequisite. Keep the bounds and reject unsafe selections. Add both explicit missing paths. |
| 2 | Integrity and correctness | A negative worker response escaped without the last context check. | medium | Always recheck before returning a result. Convert a stale negative to unavailable. A disposable launcher simulates loss between a real comparison and final inspection. |
| 3 | Correctness and integrity | An image disappearing mid-session could lose its specific reason. | medium | Include worker_unavailable with context_changed. Retain the restart requirement. Check the separate unqualified pin too. |
| 4 | Security | Parser diagnostics could include arbitrary failed selections. | medium | Reuse the existing constant diagnostic parser for project commands. Check invalid format, grant and extra path with a canary. |
| 5 | Security and correctness | CLI gap coverage did not exercise a restricted client on the same release. | medium | Start a concurrent read-only MCP session, restrict to inventory_review, check lack of earlier verification, deny the other call before dispatch and perform the allowed check. |
| 6 | Simplification | The two clients must not implement separate checkers. | review | Retain one tool description builder, dispatcher and checker. Keep image identity in one shared file. No additional provider or service. |

## Phase 4 — Validate

- Rebuilt local ARM64 kit 1.3.1, passed runtime formatting, runtime and core Clippy with warnings denied, and verified every archive member. SHA-256 08694befd0397254a776231c7918182bb17f0339f003981c59c2da2dd1c39733. Compared the corrected test executable byte-for-byte with this build. The image ID in the Rust and Python packages matches the verified 093 record.
- Personal trial with a new private Trial, release winter, policy rules-1, component web. Started the service and applied the approved preview. Ran `scorchkit-project capabilities --input modules/custom/example-report/fixtures/inventory.json --format cyclone_dx --allow inventory_scan`. The live project revision began 35a88e2e07. The CLI predicted one operation, advertised none and showed missing_grant for review plus missing_report and missing_grant for verification. Ran `scorchkit-project defense-mcp` with those same flags. Initialized, sent tools/list, saw inventory_scan only and no verified run. The review call was denied with -32602. The listed operation measured two packages and citation e762b537b7eb. The next list showed that citation with the same binding. The audit recorded the scan request and completion without an unauthorized worker call. Removed only the trial's storage.
- `python3 -Bu integrations/project/tests/capabilities.py "$kit"` passed on the corrected ARM64 executable. The real Codex app server in a disposable home discovered and called three operations, reported incomplete metadata and matched the known report. Checked two operations with no report, an independent restricted client, real service shutdown and restart, a separate project with an absent pin and a simulated loss during a real worker mismatch. The worker loss removed all callable operations. The service made no stored measurement in B02.
- `python3 -IB integrations/defense/test.py "$image_id"` and `python3 -IB integrations/defense/test_codex.py "$image_id"` passed with the original image including all four formats and actual Codex calls. No live provider, private application, AMD64 qualification, installation or publication.
- First `just check` passed 13 checks and reported one spelling error in a shortened receipt fingerprint in the notes. Reworded it and ran the spelling checker directly. No gate changes.

- `python3 -Bu integrations/project/tests/footprint.py "$kit" "$(command -v scorchkit-project)"` passed the actual 1.2 upgrade, concurrent proposals, recovery, malformed state, restart, backup boundary and rollback checks.
- `python3 -Bu integrations/project/tests/distribution.py "$WORK/kit95d" --full` passed the real installer, four formats, native OMP with both simulated providers, all six legacy roles, compilation, limits, restore, restart, upgrade, rollback, preserved edits and cleanup.
- The second `just check` passed all 14 development checks. Require the DIFF gate for delivery.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.25% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. The real Codex app server listed and executed all three checks in an isolated ARM64 project without a model.
- Submitted AAR-095. Close with the repository pipeline and run the full gate again after archival. The local 1.3.1 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Concurrent app-server launches failed | Read-only discovery took the exclusive project lock | Share the lock for read-only discovery, bound contention for new calls and retain exclusive execution | Exercise the actual app-server client plus a second restricted session |
| 2 | A missing report stopped discovery | Selection happened before prerequisites were evaluated | Surface the applicable missing-file gap while preserving invalid-file rejection | Test explicitly missing files and absent flags |
| 3 | A failed comparison omitted the post-call check | A typed mismatch interrupted the successful return path | Check in the finalization path | Simulate loss after the worker has actually run |
