---
title: Bootstrap a Docker project for native OMP review and independent report modules — notes
pipeline_id: 5b8cd212-0ff7-49d1-b4f2-f9b6556731b8
---

# Bootstrap a Docker project for native OMP review and independent report modules — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Recalled ticket 087, ticket 088, host readiness, workspace ownership and the signed reader. A global launcher can conceal missing project discovery. Verify ordinary OMP with no special launch flags. Keep runtime data separate from build products.
- The operator confirmed section 8 through plain OMP and acceptance. After acceptance restore native omp on this Mac and preserve omp-inventory. No authorization for publication, live inference or destruction of the existing VM.

## Phase 2 — Design

- Architecture confirmed by the operator's section 8 decision. Package one versioned kit with a native bootstrap, a prebuilt Rust project image using the existing ScorchKit inventory parsers and review ledger, a separate offline formatter SDK and Docker Compose storage. Keep the manager, hooks, roles, skills and documentation in the project. No replacement OMP shim. A project may contain local reports and prose without changing any managed artifact.
- The Mac Docker daemon cannot see /Volumes/Ext. Use bounded input and artifact streams to make these projects portable across mounts. PostgreSQL and the Rust service use private project volumes and Unix sockets. No published ports. Keep live provider configuration with native OMP. A transcript, a role response and a report module cannot mutate the formal observation.
- Classify selected file input as passive, creation and update as local state, Compose, Rust build and native host launches as external execution. The operator selects the project and input. Constrain paths, subprocess limits, diagnostic output and version pins. Use local intent/outcome events. Use only public base images and dependencies for builds, and isolated simulated inference for acceptance. Keep real provider and credential use outside acceptance.
- Files in integrations/project/ for the runtime, installer, project template, report SDK, build and acceptance. Separate tool guidance from the existing pure review parser under src/team/service/reviews. Update the README, security guide, project guide, roadmap, changelog, AAR and knowledge register.
- Use isolated test homes, unrelated sibling directories, fresh interactive OMP and tmux against a local simulator. Test stopped services, bad data, repeated installs, tamper checks, backup and restore, project separation, user edits and module rebuilds. Compare legacy and new inventory citations, preserve the old VM and launcher, and verify both repository receipts.

## Phase 3 — Implement

- Built integrations/project with a self-contained Python CLI, ARM64 review engine, PostgreSQL schema, separate frozen Rust compiler, report SDK, template, project hook, six OMP roles, documentation and public acceptance drivers. Reused the existing ledger and inventory parsers. Moved the host-specific guidance out of the shared parser.
- A real interactive session in tmux displayed the supplied fixture and dispatched both native roles after approval. The loopback model received independent replies. The old VM and the Docker project produced identical root and console citations. Only observation metadata is projected. No legacy evidence was removed.
- The development check first misclassified the shared parser's TOML dependency. Made the dependency explicit at its composition point and confirmed cargo-machete sees it. A private checkout pair in executable scratch space keeps the retired external Rustal location absent. Use the repository's unmodified gate with precisely the same HEAD and every worktree input and verify the receipt directly in the source checkout.
- A passive interactive hook provides the summary. The initial optional tool was absent in native manager calls and available to task children. Removed the tool, limited the hook to the interactive manager and made the acceptance model reject a child with the summary or extra tools. Changed the compiler entry file mode explicitly after a restrictive source umask prevented the unprivileged user from reading it.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Safety and correctness | Directory recursion could embed local assets in a kit | high | Fixed with template-files.txt, explicit installer inputs and regular physical file checks. |
| 2 | Integrity | A lost project identity or a different Docker context could appear empty | high | Fixed with a persistent volume marker, a stored database owner check and refusal of lost identity. Tested changed marker and missing identity. |
| 3 | Integrity and correctness | Invalid snapshot envelope could omit its source | medium | Fixed exact envelope, typed records and ID checks. Tested missing ID and corrupted final record. |
| 4 | Integrity | Cached count and citation were checked separately | medium | Fixed consistency checks and recomputed citations before OMP injection. |
| 5 | Correctness and integrity | A full-size report needed space for the trailing newline | medium | Fixed expected-file limit and ran a real 4096-byte formatter with one trailing newline. |
| 6 | Correctness | Doctor could mistake a legacy reader for native OMP | medium | Fixed both known launcher checks. Verify actual native OMP with the interactive test and login checks. |
| 7 | Simplification | Report author lacked permission to launch the compiler | medium | Fixed the skill and role to hand the manager a single explicit command for approval. |
| 8 | Lead | Legacy switch history needs a reversible native selection | medium | Extended the existing locked inventory installer with native and inventory selections. Kept saved reader and old links intact. |
| 9 | Lead | Passing a receipt path through the environment affected the nested hook test | medium | Removed the override from gate execution and confirmed the real pre-commit fixture and all 14 development checks passed in the private pair of checkouts. |

## Phase 4 — Validate

- `python3 -IB integrations/project/package.py KIT` built the pinned engine and builder. `shasum -a 256 -c SHA256SUMS` passed. `python3 -B integrations/project/tests/acceptance.py KIT` passed twice. The second run loaded both bundled image tags from the archives. Host Rust tools were absent from PATH. The project root had no application source. Native OMP 19.8.4 ran without arguments in tmux in a separate disposable home. All model requests used a scripted loopback endpoint.
- `scorchkit-project init`, `up`, `doctor`, `observe` and `history` exercised all four formats, two same-named projects, invalid local inputs, genuine standalone Rust services and PostgreSQL on Linux ARM64. The manager received the right summary, all six role definitions and review skills. The terminal prompted for the task, then BUILD and AUDIT received independent briefs without extra summary data. Both answers appeared at the manager. An unrelated folder had no project instructions. The original observations matched after all interactions.
- `test-report` and `report` compiled two different formatters without network access. The second produced the expected changed text and citation. A bad ABI and an infinite formatter were rejected. Verified compatible template rollback and reapplication on a synthetic prior version, managed-file conflicts, preservation of operator files, stopped status, resumed history, wrong checksums and atomic snapshot restoration into a separate empty project.
- Compared `omp-inventory --status` for the root and console against the original lockfiles. Both source digests, revisions, counts and citations matched on Docker. The root count is 606 and console count is 324. Retained the reported build revision difference. The new project snapshot contains two observations. The original VM and opinion history remain in place.
- After acceptance selected native OMP using the prepared Mac installer. Verified `omp --version`, `scorchkit-project doctor`, `omp-inventory --check`, `scorchkit --version` and `scorchkit-reader --check` in a fresh login shell. A new interactive session in the installed project returned the root citation prefix 9c4bcfdc6d55. The unrelated session remained ordinary and history matched the original snapshot.
- The runtime passed separate locked Clippy, formatting and dependency audit checks. The unmodified `just check` passed all 14 development checks. Require the approved `just validate` receipt to match independently at both paths before transition and rerun after archival.
- No live provider call or publication. The acceptance checks actual application behavior with controlled model replies. No target operations.

## Phase 5 — Complete

- The first delivery run passed all 21 checks with no skips and 64.17% line coverage. Both the private verification checkout and source checkout accepted its unmodified DIFF receipt before phase completion. The same HEAD and the same tracked and untracked inputs are required for that verification.
- Updated the README, local files guide, reader and legacy service instructions, project kit guides, security policy, roadmap, changelog and knowledge register. The installed ARM64 release stays outside the checkout. Operators can return to the previous inventory shortcut through the locked installer. A disposable home also exercised native selection twice, inventory reselection, refusal of an unrelated link and rollback to the saved reader.
- Submitted AAR-089 with effectiveness 4. Qualification used local simulated model responses. Operator account configuration remains with native OMP.
- Close and archive with the ticket pipeline and rerun the full delivery checks against the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Non-root builder could not read the build command | Restrictive source umask | Set an explicit read-only image mode | Build as the actual service user |
| 2 | Role received the manager summary | Shared OMP project extension | Limit the hook to the interactive manager | Assert the real child payload on a local provider |
| 3 | Hook self-test rejected a nested receipt | An exported native receipt path affected private fixtures | Use default receipt paths during checks | Verify the generated receipt independently in each checkout |
