---
title: Keep generated coverage files out of the checkout and document local outputs — notes
pipeline_id: 69c56602-4e88-420d-8977-7b49ab2100e6
---

# Keep generated coverage files out of the checkout and document local outputs — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Recalled the isolated CLI profile lesson from ticket 040 and the narrow ignore in the extension catalog notes. The previous ignore keeps raw profiles out of Git but leaves the files in Finder. The inventory guide and ticket 087 distinguish Mac activation state from exported reader packages.
- The operator requested repository cleanup and updated documentation, then identified the Downloads export folder and the zero-byte profiles. Preserve unique work and recoverable artifacts. No change to the live workflow.

## Phase 2 — Design

- The requested cleanup concerns raw profiles and exported copies. Snapshot the names already present before coverage. After the command returns, keep only newly created default profiles in a private directory under the target selected by Cargo. Skip unrelated files, directories and links. Preserve child environment isolation, selected tests, the coverage command and its exit status.
- Change bin/integration.sh and the development, review and planning documents. No production, installation or scan changes.
- Compare a pre-existing profile and a link before and after a real failed coverage run. Check the root after successful delivery coverage. Run the saved reader and manager checks, and compare archived package checksums with every extracted file. Validate before and after archival.

## Phase 3 — Implement

- Updated bin/integration.sh to snapshot existing profile names before running coverage, retain new empty or recognizable LLVM profiles under Cargo's selected target directory and propagate a failing run. No test target, excluded path or line floor changed.
- Added the local files guide and linked it from the README, development and inventory guides. The cleanup moved regenerable items to Trash. Recovery material stayed outside version control. Review and installation commands are unchanged.
- The operator also requested a clear Downloads folder if the archive was independent of it. Moved the intact folder to Documents on the same volume. The 90 files retained their original inodes and sizes. Updated the local guide.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | A second failure while collecting profiles could mask the original Cargo exit code. | Low | On coverage failure an EXIT trap preserves Cargo's status. Collection failures still fail a successful run. |
| 2 | Security | Cleared worker environments can omit the profile destination. Passing more variables to a worker would change its isolation. | Review | Kept the worker boundary. Only the host coverage command handles the files, using a private directory under Cargo's target. |
| 3 | Data integrity | An unrelated process can create a matching empty file during coverage. Ignored directories also contain earlier review records. | Low | Keep earlier paths, skip links and directories, and check nonempty headers. Document one run per checkout and avoid broad target cleanup. |
| 4 | Simplification | An ignore rule already covers these files, but it has no effect in Finder. | Review | Retained the Bash 3 compatible name snapshot and the shared coverage entry point. No additional daemon, dependency or ignore rule. |

## Phase 4 — Validate

- On the first pass before restart, `bash bin/integration.sh coverage 99` ran against a disposable PostgreSQL 16 instance with an external target. The expected failure returned 1 at 64.17% line coverage. Only the two seeded names remained at the root. The empty regular file and symlink retained their inode, size, modification time and link target. New profiles went into the reported target subdirectory. The normal floor remains 62%.
- After restart, recovered the pinned Rustal source from the existing local VM and verified it with `bash bin/console.sh preflight`. A reduced-debug scratch build produced a macOS LINKEDIT error loading the SQLx macro. Restored the default build profiles and ran `just check`. All 14 development gates passed. Seven delivery checks are deferred by fast mode.
- Ran the final `bin/integration.sh coverage 99` on a disposable Rust integration project with spaces in both workspace and external target paths. Actual coverage was 80%, exit 1 as expected. Only the empty new profile and two recognized header samples moved to a mode 0700 directory. The earlier empty file and link, a new link, a directory, an unrelated name and unrelated nonempty data stayed in place.
- Checked all three download packages against their SHA256SUMS files. The 57 files inside the archives and 80 other entries matched. The delivery plan and cost records remain with the packages. The installation uses none of those Downloads paths.
- The temporary PostgreSQL 16 client initially required a named database argument. Accepted the positional form used by the team recovery test and verified snapshot and restore through the real client. The first `just validate` then reached 64.16% at the unchanged 62% line floor. Observed seven raw files in the checkout during coverage, including one empty file. All seven moved into the external mode 0700 target subdirectory and none remained at the root. Gate 23 stopped with a missing `OMP_LICENSE` environment variable. Matched the installed OMP license against the package builder's pinned digest and supplied that path for the next run.
- `omp --check`, `omp --status` and `scorchkit-reader --check` succeeded after moving the archive. The earlier `scorchkit-reader status` matched its pre-cleanup output before reboot. After reboot it reported no enrollment. The registered location matched the same checkout path and inode with the previous device number. The original project index, all three fixture records and the readings file remain in private storage. Each saved record matched the installed copy and yielded the same display digest via the installed reader's `review-status --fixture --preview`. Left the enrollment unchanged.

## Phase 5 — Complete

- After supplying the verified license, `just validate` passed all 21 gates in DIFF mode, with no failures or skips. Integration line coverage was 64.16%. Confirmed the matching receipt before passing validation. The repository root contained no raw profiles.
- Updated the README, local files guide, development and inventory guides, changelog and knowledge register. The guide describes the archive location, disposable build output, retained evidence and the effect of remounting an enrolled drive.
- Submitted AAR-088 on 20 December with effectiveness 4. The wrapper handles normal completion and failure. An abrupt interruption can leave profiles for inspection.
- Close the ticket and archive the spec and notes through `bash bin/pipeline.sh pass complete`, then run `just validate` again and verify the new receipt.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Ignored raw profiles accumulated in the checkout. | Some instrumented children start without the destination variable. | Collect only new default profiles in a private build directory after coverage returns. | PR-scorchkit-coverage-files-001 |
