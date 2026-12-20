---
aar: AAR-085-release-source-identity
ticket: TICKET-085
pipeline: release-source-identity
status: submitted
opened: 2026-12-20
submitted: 2026-12-20
effectiveness: 5
---

# AAR-085 — Verify the canonical ScorchKit repository in distribution records

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-release-toolchain-effect-pin-001 | Ticket 026 | Keep all release inputs pinned. Correct the source name explicitly and retain exact tool and issuer checks. |
| PR-scorchkit-release-target-header-binding-001 | Ticket 026 | Rehearse a changed identity independently of checksums and target headers. |
| PR-scorchkit-host-release-001 | Ticket 057 | Recheck host package identity after editing its metadata. No existing approval is inherited. |

## What happened

The source policy still named a previous spelling of the repository. The active Git remote and the GitHub repository lookup both confirmed the canonical project. Updated one exact pin, the schema identifier, plugin links and verification instructions. Clarified how the private reader differs from the public CLI distribution.

## Novel findings

Tests that derive both their input and expectation from the same policy can agree on obsolete metadata. Compared the source with independent repository metadata. The CLI rehearsal rejects both the specific earlier spelling and another valid repository name, then separately rejects a builder mismatch with the checksums regenerated.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | The canonical repository supplied by the workflow was rejected before local release assembly. | Private distribution preparation and the public assembler entry point |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-release-source-identity-001 | Check the exact project identity against an independently confirmed repository, guide examples, host metadata and workflow references. Rehearse rejection of a different builder after recalculating checksums. | A syntactically valid repository string can disagree with the source supplied by the release workflow. |

## Effectiveness

All three updated metadata checks failed before the correction. The complete release and readiness integration groups passed afterward. The 23-file comparison changed only the expected metadata hash and the host inventory identifier.
