---
title: Generate and validate offline software inventories — notes
pipeline_id: 78f9f34e-42ee-45cd-b259-62ee77cbd8fa
---

# Generate and validate offline software inventories — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the existing inventory formats, B06 examination and manager decisions, embedded schema retriever, architecture and tool matrix. The pre-existing measurement rejects duplicate fields. Use that reader, the exact embedded schema and current assignment instead of an additional project service.
- Confirmed B07 under the operator’s explicit overnight decision delegation. Carry all 4 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Extend the assigned examination in integrations/project/runtime/src/ledger and managed policy, launcher and brief. Factor the offline schema compiler from src/supply_chain/schema.rs for both readers, add only its local files to the runtime build and lock the existing dependency. Generate deterministic CycloneDX from an explicitly selected non-executable Cargo lockfile. The CLI can save a private digest-named copy with explicit selection. Keep raw data out of MCP, journals and standard output. Limit each primary file to 1 MiB, comparison to 128 KiB and output to a bounded private document. Compare the same subject under two distinct accepted build declarations and two plan digests. Require supported flat identities and preserve ambiguity. No subprocess, discovery, extraction, remote resolution or provider calls. Exercise the installed candidate through tests/sbom.py and independent operator calls including reordering, changed fields, invalid data, absent tools, unsupported versions, replay, privacy, scope, persistence and CLI/MCP parity. Rebuild and test the existing package and distribution. Retain previous kits and volumes, stop the disposable service or reopen an untouched prior volume with its matching client to roll back. Keep Syft and native AMD64 evidence held.

## Phase 3 — Implement

- Extended the managed evidence selection with typed SBOM profiles, plan pins, earlier accepted snapshots, aggregate changes and optional private Cargo-to-CycloneDX output. Shared the embedded compiler between the project and existing supply chain validation. No new external tool or execution route. Updated runtime lock, build allowlist and local candidate to 1.3.7. Added installed-kit cases in integrations/project/tests/sbom.py.
- Countable CycloneDX 1.3–1.7 and SPDX 2.2–2.3 remain distinct from the flat CycloneDX 1.6 and restricted SPDX 2.3 package profiles. Independent full SPDX and Syft selections return open coverage. The pinned Linux AMD64 Syft archive has no corresponding reviewed local ARM64 installation. Used neither a download nor a substitute for an unavailable selection.
- Runtime and shared core Clippy passed. The initial test launch preceded archive creation. Repeated the suites against the verified extracted kit after all checksums matched.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Independent correctness and simplification, safety, data integrity | A committed export followed by a lost response could leave an identical retry without a file. | High | Require a live authorized assignment before and after regeneration. Verify the exact original output digest, reuse the private exclusive write path and test a lost copy and paused parent. |
| 2 | All three critics | The initial brief advertised the project operation as installed even if the selected generator or validator was absent. | High | Name the selected profile, unavailable reason, actual eligibility and separate permission to record a gap. Check both absent profiles before and after the attempt. |
| 3 | Independent policy, correctness and integrity | Initial executable checks missed mode changes after MCP discovery. The CLI could also read an unused record. | Medium | Validate opened file modes on every read and refuse the extra selection before reading or persisting it. Add a live permission-change case. |
| 4 | Independent integrity | A known contradiction could be skipped when a footprint inventory lacked its optional build ID. | High | Use B06 conflict semantics on both sides. Test a mismatched declared digest with no build link. |
| 5 | Maintainer simplification and gate | The runtime used the schema library through an external module that dependency inspection could not associate with its manifest. | Medium | Store the compiled immutable validator in a typed service cache. Share the original embedded retriever with the existing validation path. No exclusions. |
| 6 | Safety and scope | A full SPDX validator and architecture-matched Syft are absent. | Held | Do not infer installation from a package index. Native generator and restricted SPDX outcomes are explicit independent profiles. No platform claim beyond rehearsed ARM64. |

## Phase 4 — Validate

- Personally used the installed CLI in a fresh project. Opened and protected a plan for a five-entry synthetic Cargo lockfile, then ran `scorchkit-project managed examine --question evidence --allow sbom --authority .local/manager.json --parent "$HEAD" --request-id "$STEP" --input .local/Cargo.lock --save-sbom` with the selected local files and authority. Expected one validated, recoverable document. The native generator reported 5, validated true, output SHA-256 4a91fc6d07724084683dc6d5e5328500cbd76008b211a48928ac7968422139e2. Moving the file and repeating the request recovered identical bytes without another attempt.
- A new CycloneDX question with two equal references returned 5 packages, invalid_reference and open via MCP assignment_examine. Immediate closure was denied. After down and up the brief kept the original citation and requested more evidence. The Syft brief correctly said ineligible and permitted a recorded gap.
- Final ARM64 candidate 1.3.7 archive SHA-256 97a988079e031c898213e8462867dc724b8a56671ded404225a080d984c74713. All packaged checksums matched. Runtime and core Clippy, runtime formatting, installed sbom.py, build.py, managed.py and distribution.py --full passed. The installer, Docker compilation, restart, preserved edits, rollback, restore and OMP synthetic provider paths passed. Manager checks in two isolated homes passed before the final retry precondition. Standalone checker tests passed with the pinned worker and real Codex discovery and model-free calls. The final fast gate passed all 14 selected checks.
- The flat CycloneDX profile uses the existing embedded schemas via MIT jsonschema 0.49.9, locked checksum 59ec8a241beed129f06114aa68007e905ca350e7baeb6e17a7631bb7978d91b2. Only an explicit native Cargo generation and the named flat validators were exercised. Syft 1.50.0 was absent in the verified worker, so neither its ARM64 nor AMD64 fixture is qualified. No external full SPDX validator, native AMD64 host, provider turn, product assessment or publication. Run the unmodified delivery gate and verify the receipt before completion.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.23% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Rehearsed private generation and retry recovery, invalid references, comparison by stable identity and missing utilities on ARM64.
- Submitted AAR-101. Close with the repository pipeline and run the full gate again after archival. The local 1.3.7 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Retrying a private export initially restored the receipt alone. | The database commit and exclusive local write are separate. | Check live authority and the original output digest on an identical retry. | Exercise an interrupted export across pause and resume. |
| 2 | The initial brief overstated the installed profile. | Availability referred only to the enclosing project operation. | Report the profile and gap separately. | Test before a request as well as after it. |
| 3 | Permission and contradiction checks could miss changes or missing links. | Session-only checks and optional build logic. | Check descriptors on every selection and compare known conflicts unconditionally. | Exercise permission changes after discovery and both declaration shapes. |
| 4 | Initial fast gate reported an unused dependency. | Module imported by path. | Cache the typed compiled schema once per service process. | Check the runtime manifest and repository dependency inventory. |
