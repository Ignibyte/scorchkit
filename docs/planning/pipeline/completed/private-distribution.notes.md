---
title: Bootstrap inventory projects through a separate signed distribution — notes
pipeline_id: 16d786ac-7aec-4a02-86b6-6f46acccd56e
---

# Bootstrap inventory projects through a separate signed distribution — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Read AAR-091 and 085, their notes, the roadmap, architecture and release rules. Retain the offline kit and bind platform and identity independently. The live core is public at intake. Repository visibility and publishing require separate authorization.
- The operator requested completion of all six steps of the proposed distribution milestone. Proceed with the bootstrap, separate public surface, image publication, signed release tooling, updates and acceptance. Keep external changes pending the rollout decision.

## Phase 2 — Design

- The original design proposed private source and a release-only public tree. The operator clarified that anyone can fork the public source. Keep Ignibyte/scorchkit public and use npx with a separate public GitHub repository. No npm publishing account is required. Keep all operations on the passive inventory kit. A portable Python executable can also be a dependency-free npx bin. Use a signed channel record, a fixed publisher, an embedded verification key and per-platform CLI and OCI hashes. Run only on a local Docker engine. Download the compiler on demand. Existing projects retain the exact CLI matching their lock. Separate checks for installation and project changes permit staged updates and explicit rollback.
- Keep the original complete archive for offline use. Publish from a verified exact release to a separate repository with a source-free history. Use a private signing key outside the distribution. Check manifests, platform and executable headers, file identities, SBOMs, signed metadata and readback before public promotion. Only the operator can authorize external publication or changed repository visibility.
- Work in integrations/project/distribution for launcher, publisher, tests, documentation and release material, update project guide, SECURITY, roadmap, changelog and ticket records. The host does not supply credentials to a registry container or OMP. Enforce bounded signed inputs, local audit records and explicit network origins.
- Exercise real package and fresh install with two Docker platforms, deliberate corruption, unrelated command and folder, no-core launch, isolated OMP and custom reports. Check offline re-use, no initial compiler, exact project selection, explicit updates and rollback. Run just check and both just validate receipts.

## Phase 3 — Implement

- Implemented signing, assembly, OCI publication, immutable draft readback, native OMP launch and signed updates in integrations/project/distribution. Created the empty public distribution repository. The private signing file stays outside both repositories. The online channel reuses the allowlisted 1.2 kit and verifies its release assets independently of the registry. Native OMP owns provider selection.
- An initial publisher draft reused a name for both image kind and key path. The verification run stopped before signing and the independent signing input now has its own name. The first test of a cold CLI report also caught status text preceding JSON. Send load progress to stderr and retest with missing images.
- The operator kept core public. They chose GitHub npx as the bootstrapping mechanism. The two repositories have independent histories. Registry outages use a separately verified release image. The user can opt into the update command from a byte-identical prior offline release with --adopt.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Independent correctness | Selecting the next installed version could roll back to an unused kit if an upgrade skipped a version. | High | Record a predecessor per project identity and destination and exercise a skipped version. |
| 2 | Independent preservation | Damage to an unrelated cached version could block history or shutdown. | High | Load and verify just the requested version. Reject a damaged selected kit and preserve other projects. |
| 3 | Independent user experience | Unmatched adoption could stage files, and interrupted startup lacked a resume command. | Medium | Check existing launchers before activating a release, verify the original offline link before staging, and print PATH and recovery steps. |
| 4 | Independent publisher | A different Git revision or changed build inputs could be labeled as the source. | High | Verify the offline installer and CLI contents against Git, bind exact recipe and lock hashes, label the compiled source linkage as an attestation. |
| 5 | Independent publisher | Main might advance during draft upload and readback. | High | Check tag, signed version and ancestry immediately before promotion. Fast-forward only. |
| 6 | Lead security | Metadata and unknown directories could pass through the retained archive. Size limits needed enforcement during transfers. | High | Require known directories and neutral ownership, restrict PAX fields, match image and file limits and enforce subprocess write ceilings. |
| 7 | Lead simplification | A credentialed install would frustrate the single-command goal. | Medium | Reuse the original CLI archive and signed GitHub downloads, leave native OMP in charge of accounts. |

## Phase 4 — Validate

- Operator explicitly approved a locked GitHub release and permanent public visibility for all three container packages. Enabled immutable releases only on Ignibyte/scorchkit-distribution. Confirmed Ignibyte/scorchkit remains public.
- Used assemble.py on the retained 1.2.0 multi-platform archive at df9652cc217cd35ec84dc91b94f65b4379d0a5a8, passing its approved SHA-256. Checked the signature, command and workflow hashes, bounded platform payloads, offline archive and inventories through publish.py verify. Inspected the ten allowlisted Git files. Checked all three OCI indexes and six platform digests through registry.py against loopback with an empty Docker profile.
- Ran the documented channel.py commands against a separate signed lab with disposable homes, npx, Docker, tmux, native OMP and a loopback provider. Initial cold ARM64 and emulated AMD64 trials opened the manager in a new project, delegated two roles, ingested synthetic inventories, loaded the compiler only on demand and built a modified report. A separate no-mount Linux VM exercised the packed npm bin with no source checkout or host Rust and retained a record after restart.
- Use just check for the fast checks and just validate with the temporary PostgreSQL service, real browser and native OMP. Validation and delivery receipts are checked by the pipeline after each run.
- Both architectures passed the expanded channel.py trial including missing tmux, an unrelated command, damaged metadata, invalid update bytes, signed replay, a staged intermediate kit, exact rollback, damaged unrelated CLI, handoff preservation and adoption of the byte-identical offline command. The isolated local registry held three verified indexes. The compiler ran inside Docker. just check passed its 14 fast checks.
- Ran publish.py stage on the authorized GitHub repository. Verified tag cbf84eefdcc805157e89f15a94c2f5585b3d9c66 and downloaded all 17 draft assets. File hashes, names and sizes matched the signed candidate. The GitHub archive form of npx displayed help from a new Ubuntu VM. The shorthand cannot select a default branch in a tag-only repository. Exercise it again after publishing main.
- Rejected a changed database archive, a different signing key and a revision lacking required build files. The validation receipt matched after just validate with PostgreSQL, browser and native OMP. All 21 checks passed without skips. Coverage was 64.17% of lines.

## Phase 5 — Complete

- Ran publish.py promote with registry delivery. GitHub confirmed the immutable release and the verified attestation matched the Git commit and all 17 download hashes. [The image workflow](https://github.com/Ignibyte/scorchkit-distribution/actions/runs/50892712532) succeeded for the runtime, database and builder on both architectures.
- npm 12 initially rejected the bare GitHub package. Added the scoped --allow-git=root option. Ran npx --yes --allow-git=root github:Ignibyte/scorchkit-distribution with a new folder on clean Ubuntu ARM64 with npm 11.21.3. Native OMP 19.8.4 opened the empty folder in tmux. It read a synthetic CycloneDX count of two packages, and two delegated roles returned. Startup used only the runtime and database. Running test-report and report fetched the separate builder, returned valid JSON and exported the cited report. A snapshot and service restart retained one record. All three signed release downloads worked without GitHub or registry credentials.
- macOS with npm 12.2.3 successfully created a project with the published package, --no-launch and emulated AMD64 in a separate home, ran doctor and update and stopped its services. Confirmed the user-facing default branch only differs from the immutable v1.2.0 tree in README.md, with the command for both npm versions. The existing Mac project, launcher and account did not change.
- Updated the startup guide, publisher guide, root README, security classifications, changelog, roadmap and knowledge register. Only Ignibyte/scorchkit-distribution received public files. Core repository visibility remained public.
- Verified the public issuer metadata and anonymously checked each of the 17 release URLs through the restricted release asset redirect. The HTTP lengths and signed checksums agreed. A second Mac home used a copy of the actual offline command. Explicit --adopt retained that file, switched only the test symlink, passed doctor and updated to the published channel. The live Mac still points to its original 1.2.0 release. The final documentation changes also passed the 14 fast checks.
- Rollout blocked at package visibility. GitHub disabled the Public control on the runtime package under the organization's private-only package creation policy. A fresh Docker profile still gets an authentication requirement for all three v1.2.0 indexes. The requested package publication is approved. Temporarily allowing every member to create public packages needs a separate decision. No organization policy was changed. After authorization, restore the original setting immediately after changing the three packages, then verify all signed indexes and platforms anonymously and exercise the public install in an empty Docker store before closing and rerunning the delivery gate.

- The operator approved temporarily enabling public package creation. Changed only scorchkit-builder, scorchkit-runtime and scorchkit-database to public. A browser interruption prolonged the temporary permission. Restored private-only creation after the third package, then reloaded and confirmed public and internal creation off, private on and repository inheritance still on. The organization still listed exactly those three packages.
- Used a new empty Docker profile with registry.py. All three public v1.2.0 indexes and six platform digests matched the signed manifest. In a fresh Ubuntu VM, confirmed no GitHub or registry login, no prior images and no Rust compiler. Ran the documented npx command with npm 11.21.3. The manager opened in Lime Sample with six roles, returned an empty-state answer, then delegated BUILD and AUDIT on a fictional two-package inventory. Only the service and database were present at creation. The first report pulled the builder. Both the test and export named the two entries. Backup and a restart retained the record. The event log showed three successful registry pulls and no fallback downloads. Docker inspected the signed IDs and platforms for all six actual images, including anonymous AMD64 pulls.
- Submitted AAR-092 and recorded failures and prevention rules. Archive via the complete transition and run the full delivery gate on the archived files.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Report JSON parse on first use | Pull progress on stdout | Move progress to stderr | Exercise machine-readable operations with a cold image store. |
| 2 | Rollback selected a skipped release | Global version ordering was used as project history | Bind predecessor to project identity and target | Rehearse staged intermediate releases and verify original lock bytes. |
| 3 | npm 12 blocked the GitHub package | Git dependencies require explicit opt-in | Use --allow-git=root per invocation | Rehearse with both npm versions and no credentials. |
| 4 | Published images were initially private | Organization package creation settings are independent of the repository | Verify signed image downloads and treat package visibility as a separate rollout decision | Check anonymous pulls independently from the publisher workflow. |
