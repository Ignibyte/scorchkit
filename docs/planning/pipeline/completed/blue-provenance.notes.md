---
title: Verify supplied release records and license declarations — notes
pipeline_id: c794cbb9-75f0-4447-b9b6-98bf70b2ca01
---

# Verify supplied release records and license declarations — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the B06 and B07 case logs, offline issuer, control producer policy and withdrawal rule, project distribution verification, SPDX enum and recorded tool inventory. The local worker lists sqv 1.5.0-1 and lacks REUSE and Cosign. Use the existing B06 synthetic issuer harness only for isolated test records. Preserve the verified distribution key and use no real signing material.
- Confirmed B08 under the operator’s explicit overnight decision delegation. Carry all 4 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Add one managed provenance criterion to integrations/project/runtime/src/ledger, the BUILD grant, brief and installer. Share the existing issuer and build checks, sign nothing in the product. The operator fixes the expected license document, optional signed record, key and producer digests in the trusted plan. Use the project clock and require policy lifetime through the review deadline. Missing or withdrawn approval prevents a current pass. A later policy change requires a new accepted revision and plan. Read one bounded SPDX JSON and at most one 16 KiB statement, no raw fields in receipts or model context. Report single declared license IDs, omissions and ambiguity independently from signature and binding. Use the already packaged SPDX list. Run new tests/provenance.py against the installed kit, including altered data, previous release, expiry, withdrawal, unknown formats, license gaps, CLI/MCP and restart. Check sqv only in a disposable network-disabled pinned worker with its own retained index, no application keys, accounts or signature generation. Keep Cosign, REUSE and general OpenPGP unavailable with explicit reasons and platform evidence. Roll back using the earlier kit and untouched pre-upgrade volume. No migration, publication, network adapter or signing interface.

## Phase 3 — Implement

- Added a managed BUILD release and declaration check to the immutable question plan, brief, service decision, CLI and MCP. Extracted the B06 generic statement reader and exact subject matcher. Pin both public issuer and producer, check withdrawal and require validity through the project review deadline. Do not alter existing producer, control or distribution formats. License metadata uses the embedded SPDX ID list independently of producer verification.
- Added a new installed-kit scenario and runtime 1.3.8 candidate. Tests use the existing isolated fictional issuer helper. Production accepts only public material. No signing interface, cloud request, key import or external checker is exposed to the project.
- The pinned worker is missing the saved Kali InRelease file. Verified its sqv binary, existing keyring and rejection of a synthetic malformed clear-signed record instead. Record the prior successful distribution-only case as historical. No matching application OpenPGP trust policy or Cosign bundle, no REUSE executable. Keep all three explicit exclusions and native AMD64 held.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Independent correctness and integrity | The embedded list of license identifiers also includes standalone exception IDs. A name-only match promoted some exceptions. | High | Verify the embedded snapshot digest and take its license segment only. Check both a named exception and Linux-syscall-note. |
| 2 | Independent integrity and correctness | A matching statement could leave unsupported license metadata null. | Medium | Return an explicit unsupported_document coverage outcome independently of binding. Include signed unsupported bytes. |
| 3 | Independent safety | An unused file option could be read or written into the host configuration before the service rejected the selection. | Medium | Reject any auxiliary document lacking an approved digest before reading inputs or producing config. Test an extra record against a declaration-only question. |
| 4 | Independent safety and correctness | Missing utilities had exclusion codes alone. | Medium | Identify release and license profiles separately in the receipt. Add both platform outcomes and the limits of the distribution-only sqv exercise to the guide. |
| 5 | Independent simplification | Three checks relied on the same inventory conflict rule. | Low | Share the exact predicate across B06–B08 and retain each caller’s failure reason. |
| 6 | Maintainer | Wrong-project fixture initialization raised a duplicate argument error. | Medium | Distinguish the disposable trial object from the overridden project field of its test record and rerun. |

## Phase 4 — Validate

- Personally used the installed `scorchkit-project managed examine --allow provenance --question evidence --input .local/packages.spdx.json --record .local/release-statement.json` workflow with private fixture paths, the approved parent, request ID and manager authority. Kept the exact same signed synthetic five-package inventory across two plans. Expected the approved binding to verify and the withdrawn producer to remain open. Observed verified then withdrawn_producer. Both matched the same bytes, with 2 recognized, 1 missing, 1 unasserted and 1 ambiguous declaration. The separate licenses question reported declaration_gap. MCP reattached to both and returned the identical citations. Immediate closure was denied in both states.
- ARM64 package 1.3.8 SHA-256 424d198384cd3f4491753374ef2cac1287f77296170673fba689ec36a622d93f. All component checksums, Rust formatting and runtime and core Clippy passed. Public provenance.py, build.py, sbom.py and distribution.py --full passed including expired, altered, wrong scope and issuer, malformed statements, unavailable applications, CLI/MCP restart, legacy build/record checks, private exports, OMP local fixtures, installation, preservation, rollback and restore. The existing isolated fixture helper supplied synthetic statements. No product signing. All 14 selected fast checks passed.
- Used the pinned ARM64 worker without networking or mounts. Installed /usr/bin/sqv 1.5.0-1 from Sequoia, LGPL-2.0-or-later, SHA-256 8398299a950158d5027dcf508901701bd6c535d90afd3c51276ed4ad1979cc2d. Fixed nonroot exercise with a 96 MiB read-only container and 20-second client limit rejected a malformed fictional clear-signed record. No output document was retained. The previous [Kali index result](../../intake/INTAKE-blue-capabilities.md#signed-package-index-check) is historical. Its index is absent. No current positive OpenPGP claim. REUSE and Cosign absent. No native AMD64, application OpenPGP, new worker operation, external account, publication or live product trial. Run the full DIFF gate.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.23% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Exercised release evidence and license coverage independently through ARM64 CLI and MCP.
- Submitted AAR-102. Close with the repository pipeline and run the full gate again after archival. The local 1.3.8 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A recognized standalone exception appeared to be a declared license. | The CycloneDX enum includes both. | Pin the reviewed list, read the license portion and count unknown expressions separately. | Check entries with and without the word exception. |
| 2 | Missing coverage on an otherwise valid signed artifact was unclear. | A null returned from the reader had several possible meanings. | Preserve the binding and give unsupported declarations their own coverage status. | Signatures and declarations need separate assertions. |
| 3 | A wrong-project fixture failed before the CLI scenario. | The helper and subject used the same parameter name. | Rename the helper argument. | Require the service decision in each negative case. |
