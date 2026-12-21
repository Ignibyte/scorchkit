---
aar: AAR-088-coverage-files
ticket: TICKET-088
pipeline: coverage-files
status: submitted
opened: 2026-12-20
submitted: 2026-12-20
effectiveness: 4
---

# AAR-088 — Keep generated coverage files out of the checkout and document local outputs

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-cli-profile-001 | Knowledge register | Yes. Isolated children can lose the coverage destination. |
| AAR-087-omp-review-recovery | Installed review history | Yes. Keep the original signed reader, review state and rollback links. |

## What happened

The operator found empty profiles in the checkout and an unfamiliar Downloads folder.
The first cleanup moved 483 profiles, including 112 empty files, to Trash.
Verified the extracted installers against the three retained archives before
removing the duplicate extractions. Moved the packages, plans, cost records
and verification material to Documents. Preserved the installed profiles,
named evidence directories and review history.

## Novel findings

Git ignore rules have no effect on Finder. The coverage wrapper can retain
new raw profiles without changing what isolated children inherit. An ignored
build directory can also contain historical review records. Check its contents
before removing a cache.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-coverage-files-001 | LLVM created raw profiles outside the configured target when a child started without a profile destination. | Repository root during integration coverage. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-coverage-files-001 | Snapshot existing names. Move only recognized new regular profiles to private build storage, even on failure. Inspect ignored directories before cleanup. | Keeps earlier files, links and historical evidence intact without changing the measured run. |

## Effectiveness

The failed coverage case preserved an existing file and link. A full run
collected all seven generated profiles, including one empty file, and left
the root clear. The [local guide](../../../guide/local-files.md) covers
hard interruptions and concurrent writers. A remount changed the old reader's
device identity. The three saved fixture screens were reproducible separately.
The enrollment remains unchanged.
