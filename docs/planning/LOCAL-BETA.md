# Product readiness review · 17 December 2026

**Ready for a limited local beta for evidence review.** The intended user is a
trusted operator with existing records. The decision covers named inventory questions,
scoped saved exports and local control reviews with optional specialist rounds. It makes no determination
about application security or release approval for the product under review.

| Capability | Evidence available | Operating limit |
|---|---|---|
| Managed inventory | [Isolated client trial](pipeline/completed/isolated-inventory.notes.md) and independent reader | Pin the exact artifact and module. Repeat the fixture check on a new Linux host. |
| Saved finding import | [Initial projection](../../tests/fixtures/reviews/daybreak.json) and a zero-row provider response | An operator selects a complete, revision-specific projection. No provider credentials or background collection. |
| Triage and remediation | [Worked review](../../tests/fixtures/reviews/checked.json) and [CLI integration scenarios](../../tests/cli/imported.rs) | Changes are recorded as evidence. The tool cannot patch a product or modify cloud status. |
| Verification | Case, revision, change, result and evidence are bound together. A new failure can overturn a prior pass. | A submitted receipt can be checked for consistency. Independently authenticate its origin and retain a trusted history digest. |
| ARTEX handoff | The run and ledger use the existing [saved-run verifier](../architecture/mcp.md#tools). | External hints cannot prove scanner coverage. Keep the decision report with the ledger. |
| Host preflight | [Two-host comparison](../architecture/host-readiness.md#cross-host-check-on-17-december-2026) and [operator guide](../guide/host-readiness.md) | Collect files and catalogs independently. Verify the running host, hook and policy separately. |

## Scope of the next product review

The [foundation rehearsal](../guide/foundation-rehearsal.md) carried two
synthetic records through four reviews, a separate closing opinion, a trusted
Stop and restart. A later retest reopened a previously confirmed repair.
The [delivery condition](FOUNDATION.md#6-foundation-rehearsal) must hold
before the PHP evidence review. Prior product observations below are historical.

The [two offline trials](../research/standalone-decisions.md) are closed.
The local review host requires neither Guardana nor AgentShield. Verify
the reviewed file set, actual loaded settings and trusted callbacks separately.

## Control and specialist review

[Control review](../guide/control-reviews.md) records formal decisions from
the pinned plan and supplied proof. [Ticket 049](pipeline/completed/specialist-review.notes.md)
exercised four distinct specialist assignments, a separate closing review,
a trusted host Stop and portable replay. Changing the closing skill rejected
the obsolete answer while preserving unrelated specialist assignments.
The host owns session dispatch and reviewer attribution. The CLI checks
record consistency and cannot authenticate a model or a person from a hash.

The PHP rehearsal used synthetic staff in one organization. It reproduced
same-client sign-out. The signature was missing, so SESSION remained
unverified. TENANT, AUDIT and BUILD remained unexamined. The earlier Rustal
tests concern a different application revision and cannot supply PHP proof.
The [product phase](ROADMAP.md#after-the-foundation) records the remaining
evidence needed after the rehearsal.

## Saved export walkthrough

The scoped Daybreak read returned zero findings and no recorded scans. The
import retained the unknown processing status. The two-finding fixture
recorded one supplied pass and one outstanding context request. The upper
bound exercise used 128 synthetic items and 512 decisions. All three reviews
reopened through `review_saved_run` with incomplete coverage. Their counts of
unexamined requirements were 1, 3 and 129 respectively. Each finding needs
independent verification and the overall assessment needs its own evidence.

## Before wider use

The following product checks remain separate from synthetic qualification.

1. Reconcile one genuine nonempty saved export against its original records.
   Confirm identification, severity, revision and status mapping with the operator.
   Only synthetic data exercised the nonempty lifecycle in this review.
2. Compare a real remediation with its independent check and obtain reviewer
   sign-off. Keep the report private. A zero-row export and a passed fixture
   cannot substitute for this step.
3. For shared operation, establish authenticated input custody, concurrency
   control and a retention policy. The CLI has no shared state or trusted
   clock. Two offline copies can diverge. Reconcile them against the retained
   digest before accepting another decision.

## Repeat the review

Use the [operator walkthrough](../guide/saved-findings.md) and record the
revision, input digests, fixture label, scope, outstanding decisions and
review head. Stop on a missing page, mismatch, stale parent or untrusted
receipt. To roll back a local review, retain the disputed copy separately
and reopen the last independently pinned input. No database migration or
provider writeback is involved.

The repository [development workflow](../guide/development.md) still requires
both delivery validation runs. The generated delivery receipt applies only to
its matching worktree.
