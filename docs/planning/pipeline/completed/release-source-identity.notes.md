---
title: Verify the canonical ScorchKit repository in distribution records — notes
pipeline_id: 77b4d00b-132b-4f1b-91d4-5ecc7baabcf0
---

# Verify the canonical ScorchKit repository in distribution records — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Keep all release inputs pinned. Correct the source name explicitly and retain exact tool and issuer checks. Rehearse a changed identity independently of checksums and target headers. Recheck host package identity after editing its metadata. No existing approval is inherited.
- The operator requested distribution preparation after the reader work. The workflow source comparison failed for the verified project name. The local test archive remains private and has no public release authority.

## Phase 2 — Design

- Pin the current canonical project spelling in the source policy and user-facing verification examples. Keep the verifier and workflow identity template strict. Add public contract coverage for source links and a controlled alternate builder in the existing rehearsal. Update only the host manifest metadata and patch version. No new grants, runtime capabilities, network code, trusted issuers, service access or public uploads.
- Files include release/policy.json, release/scorchkit-release-manifest.schema.json, plugins/scorchkit/manifest.json, tests/release_contract.rs, bin/release.sh, docs/guide/releases.md, README.md and docs/planning/ROADMAP.md, changelog and planning records.
- Exercise the public assembly rejection order on a missing stage for the active, old and unrelated names. Run the release and host self-tests and the integration contracts. Verify the workflow still uses the GitHub repository and ref. Run just check, both receipt gates, the final source check and the private signed reader rehearsal.

## Phase 3 — Implement

- Replaced the obsolete source name in the release policy, schema identifier, two guide examples and plugin metadata. Bumped the host metadata patch to 0.4.1 and documented the private reader path in the README. Extended existing contract checks for the workflow, schema, guide and host. Added a source mismatch and a different provenance builder to the isolated rehearsal.
- The release assembly command was invoked with a deliberately absent stage. This isolates the name check before any binary or signing operations. The full assembly rehearsal used the existing private synthetic fixture. Kept the generic schema shape, release workflow, features, issuer, signing and access permissions unchanged.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The policy, schema identifier, both verification examples and the three workflow identity entries agree on one canonical project. | Info | The integration checks pin the identity template and guide to the same verified source. Git origin and the repository connector agree on Ignibyte/scorchkit. |
| 2 | Security | Verification preserves all original workflow permissions, subject checks and signing constraints. | Info | Rehearsed a different repository and a different builder with renewed file checksums. The qualifier rejected both inputs. No real tag or package was published. |
| 3 | Data integrity | The generic negative case did not name the historical spelling used in the initial failure. | Low | Retained a separate rejection test for the previous spelling. Repeated the public checks and the self-test. Only plugin metadata changed among the 23 released host files. The inventory identifier changed as expected. |
| 4 | Simplicity | Static review found no extra configuration or workflow needed. | Info | Reuse the policy template, existing integration suite, negative fixtures and exact comparisons. Keep the purpose of the private reader separate in the guides. |

## Phase 4 — Validate

- The first fast run caught three calls to `expect` outside a test. The helper now returns errors to the integration test. All original identity assertions remain in place.
- Ran bash bin/release.sh assemble with an absent staging directory, a syntactically valid tag and the current commit, varying the repository. Ran bash bin/release.sh --selftest, bash bin/host-contract.sh --selftest, cargo test --locked --all-features -p scorchkit --test release_contract and the CLI readiness integration group. Compared review-host --manifest with the previous host inventory and measured all 23 files.
- Before editing, the verified GitHub name was refused and the former spelling passed the repository comparison. The new checks failed against the old metadata. After editing only the canonical project reached the missing-stage check. Both invalid sources and the altered provenance builder were rejected in the existing synthetic rehearsal. All six release and six readiness tests passed. Only the plugin manifest digest differed. Both role and operation catalogs were unchanged.
- All 14 fast checks passed. Run the complete delivery gate against an isolated database before and after archive. Recheck the receipt on the exact pushed commit.
- The fast gate defers seven checks. No signed public tag, deployment, credential change or upload is part of verification. The separate Rustal dependency remains blocked for hosted CI. Apple silicon reader testing uses a private package and its own verification record.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.16% line coverage. The transition checked the receipt.
- Updated the README, verification guide and roadmap. The private candidate remains subject to separate acceptance and public release controls. Submitted AAR-085.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | The canonical repository supplied by the workflow was rejected before local release assembly. | A syntactically valid repository string can disagree with the source supplied by the release workflow. | Check the exact project identity against an independently confirmed repository, guide examples, host metadata and workflow references. Rehearse rejection of a different builder after recalculating checksums. | PR-scorchkit-release-source-identity-001 |
