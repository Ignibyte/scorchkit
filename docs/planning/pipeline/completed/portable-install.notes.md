---
title: Distribute one prebuilt project kit for ARM64 and AMD64 — notes
pipeline_id: 9fd03cae-0928-4361-8a0f-70f01eb856cf
---

# Distribute one prebuilt project kit for ARM64 and AMD64 — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Recalled 089 and 090 and reviewed their pipelines and project architecture. A fresh home alone cannot demonstrate a clean installation. Docker may use a different architecture and image store from the host.
- The operator requested all remaining work including a local commit, testing on a clean machine, live provider switching and restart, packaging and installation instructions. They explicitly allowed preinstalled containers or a container build. Use preinstalled components with Rust confined to the image build and custom compiler. The prior checked delivery was committed as 7084a8f.

## Phase 2 — Design

- The operator authorized the preinstalled container option. Build one archive containing an installer and architecture-specific payloads with the same public commands. Use local Docker metadata for automatic selection. Reuse a healthy existing install, refuse collisions and activate changes only by explicit command. Existing projects keep their versioned launcher until upgraded. Keep native OMP and its private profile outside the kit.
- Update integrations/project/package.py, Docker recipes, CLI, Compose template, operator guides and public tests. Add an installer and distribution tests. Update README, SECURITY, roadmap, changelog and knowledge. Classify release checks as passive input, per-user installation and logs as local state and local Docker as existing external execution. Restrict archive paths, digests and image identities. Never grant project code the host socket.
- Test the existing Mac and an independent clean Linux guest without any source mount. Exercise Linux ARM64 and AMD64 using emulation where necessary. Verify the real kit, edited report, isolation, backup, upgrade, blocked writes and rollback. Exercise a second live provider and actual resumed conversation with synthetic prompts. Confirm the operator profile and history are preserved. Run just check, validate, archive and validate again.

## Phase 3 — Implement

- Built both Linux targets in a dedicated Docker builder. The 1.2 kit packages the independent runtime, PostgreSQL and report compiler, with explicit Compose platforms and pulls disabled. A verified launcher installs per user with automatic Docker selection, a documented override for emulation, private installation log, staged upgrades and original platform checks. Added public installer tests alongside the existing acceptance scenario.
- Docker on this Mac exposes ARM64. Created a fresh Linux guest with no host mounts and verified AMD64 container support through Rosetta. AMD64 native CPU hardware is outside this trial. Prepared a second clean guest with empty image storage, native OMP, Python and tmux. The first AMD64 rehearsal passed all roles, report compilation and recovery. A second provider, Apple on-device, returned the correct fictional project and checkpoint before and after a complete tmux restart.
- User-visible setup, upgrade and recovery are in integrations/project/README.md with project-level guides, scope and trust boundaries in SECURITY.md. Pinning PostgreSQL in the bundle removes the prior first-start pull. No changes to the Rust service or its report ABI.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Installer and evidence | Older versions may live anywhere on PATH. A first managed installation cannot identify an arbitrary legacy executable. | Medium | Documented saving the full old kit, handling name conflicts, checking PATH and rollback. Test retained 1.0 and 1.1 executables independently of the compatibility fixture. |
| 2 | Installer | An emulation override could be lost at activation. | High | Require explicit selection before changing an active architecture. Document both invocations and legacy ARM64 limitations. Exercise refusal. |
| 3 | Evidence | A synthetic release with today's lock omits the old ARM64 default. | Medium | Exercise locks without a platform, verify cross-platform rejection and preserved bytes. |
| 4 | Evidence | Replacing the archive alone will not repair changed installed files. | Medium | Document preservation of the damaged copy and test that retries refuse replacement. |
| 5 | Package | A separate BuildKit driver may leave the result in cache. | High | Explicitly load each single-platform build and verify its OS, architecture and identity. |
| 6 | Package | A mutable compiler target cache may reuse stale files after restoring source. | Medium | Keep registry caching and use content-keyed build layers for compilation. |
| 7 | Package | Waiting for the exporter after consuming stdout does not bound the copy. | Medium | Bound the export to a private scratch file before compression. |
| 8 | Package | Cached images triggered duplicate inspect calls. | Low | Recheck only after a load. |
| 9 | Lead, data and security | The Mac already has an open OMP session. Emulation and scripted models prove different properties from hardware and live model runs. | Medium | Use isolated data, leave the open session available, label the evidence and avoid changing any global OMP settings. |

## Phase 4 — Validate

- Built with `python3 -IB integrations/project/package.py` in a dedicated Docker guest. SHA-256 of the 938643806-byte local archive was `56a55a018020417fbbb74fd0b06d00e08442903860cafc0f0f7e406f1707d7d6`. Verified the outer digest, 21 archive entries, all checksum files, 54 expected entries in each zip application, template digests, private modes, approved project OMP settings and absence of user profiles or a core checkout.
- On a separate Linux ARM64 VM with no host mounts, empty Docker storage and neither Rust nor ScorchKit, used only the archive and prerequisites. Ran the guide through `python3 -I install.py`, PATH, init, up, doctor and plain native OMP 19.8.4 in tmux. A loopback provider saw zero records. After observe on the CycloneDX fixture it delegated to two reviewers. Both test-report and report returned two entries and the expected citation. Down and up retained the record. Docker reported three image loads, zero pulls and exact matching identities. Removed this disposable machine.
- Checked the original 1.0.0 and 1.1.0 kits and used their commands on two disposable projects. Each stored one two-component observation and a handoff. The wrong platform refused upgrade without changing data. A same-platform upgrade, rollback using the authentic old executable and second upgrade all preserved identity, handoff and records. The 1.2 installer staged a verified release alongside the open Mac project. Its active 1.1 command and two saved records stayed available.
- Apple on-device replied twice in native OMP and correctly identified a fictional checkpoint and project in a fresh process after a complete tmux restart with `omp --continue`. Repeated with the final 1.2 payload on an upgraded project and a different code. The second question contained neither value. Both responses in the session identified the live on-device provider. Mac provider configuration and native binary matched their starting digests. Blackfrost's prior live trial is separate. Early attempts stopped at the Keychain step. Starting the resumed session from a dedicated Terminal window let the operator time the prompt. Blackfrost DeepSeek completed a new reply matching the checkpoint and project from the Apple session. All three provider replies shared one saved OMP session.
- Ran `python3 -B integrations/project/tests/distribution.py EXTRACTED --full` with automatic selection and again with `--arch amd64`. Each run passed all 15 checkpoints including native OMP with two scripted providers and six roles, all four formats, unrelated directory isolation, Docker report edits and limits, clean backups, invalid restore, rollback and setup conflicts. Installer tests covered unrelated files, corrupted payload and installed bytes, nonlocal Docker refusal, link protection, staged activation and an explicit change of architecture. Cleaned disposable volumes. Copied the verified tarball, checksum and standalone guide to the operator's private local releases folder.
- `just check` passed all 14 fast gates. Use `just validate` with PostgreSQL 16, Chrome and pinned native OMP for the receipt before passing validation and again after archival. AMD64 ran via Rosetta on Apple silicon. No native AMD64 machine or public publication was part of this local run.

## Phase 5 — Complete

- `just validate` ran all 21 checks in diff mode with zero skips, 64.17% line coverage and a matching receipt. Pipeline validation passed before documentation and archival.
- Updated README, operator installation and recovery instructions, project guides, security assumptions, roadmap, changelog and the knowledge register.
- Submitted AAR-091 with the platform and repair findings. The local release is separate from project data. No public upload.
- After operator confirmation, saved a full folder copy and verified the exported snapshot digest and both records before stopping the Mac services. Upgraded, checked the matching project and history before activation, then verified the active command, unchanged custom files, and the existing live-summary fixture. Retained the old executable and the private backup for rollback.
- The completion transition closes TICKET-091. Archival requires another run of `just validate` and a matching delivery receipt.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | First archive inspection rejected the project policy file. | An ad hoc check treated every config.yml as a user profile. | Compared exact paths and bytes to the public template and checked the complete file allowlist. | Distinguish checked-in policy from private provider settings. |
| 2 | First test wrapper stopped on an empty flag array. | The Mac shell rejects empty array expansion under nounset. | Invoked each documented test with explicit arguments. | Exercise the actual release with both default and explicit selection. |
| 3 | The local test provider logged a broken pipe sending an unsupported-method response. | A client disconnected during the 501 response. | Confirmed the unrelated error path in the Python server and verified all model replies, role names and prompt checks independently. | Treat completed role and terminal assertions as the evidence. |
