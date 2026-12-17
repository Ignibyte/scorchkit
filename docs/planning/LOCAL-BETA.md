# Product readiness review · 16 December 2026

**Ready for a limited local beta for evidence review.** The intended user is a
trusted operator with existing records. The decision covers a named inventory
question or review of a scoped Daybreak export. It makes no determination
about application security or release approval for the product under review.

| Capability | Evidence available | Operating limit |
|---|---|---|
| Managed inventory | [Isolated client trial](pipeline/completed/isolated-inventory.notes.md) and independent reader | Pin the exact artifact and module. Repeat the fixture check on a new Linux host. |
| Saved finding import | [Initial projection](../../tests/fixtures/reviews/daybreak.json) and a zero-row provider response | An operator selects a complete, revision-specific projection. No provider credentials or background collection. |
| Triage and remediation | [Worked review](../../tests/fixtures/reviews/checked.json) and [CLI integration scenarios](../../tests/cli/imported.rs) | Changes are recorded as evidence. The tool cannot patch a product or modify cloud status. |
| Verification | Case, revision, change, result and evidence are bound together. A new failure can overturn a prior pass. | A submitted receipt can be checked for consistency. Independently authenticate its origin and retain a trusted history digest. |
| ARTEX handoff | The run and ledger use the existing [saved-run verifier](../architecture/mcp.md#tools). | External hints cannot prove scanner coverage. Keep the decision report with the ledger. |

## Observed during the walkthrough

The scoped Daybreak read returned zero findings and no recorded scans. The
import retained the unknown processing status. The two-finding fixture
recorded one supplied pass and one outstanding context request. The upper
bound exercise used 128 synthetic items and 512 decisions. All three reviews
reopened through `review_saved_run` with incomplete coverage. Their counts of
unexamined requirements were 1, 3 and 129 respectively. Each finding needs
independent verification and the overall assessment needs its own evidence.

## Before wider use

1. Reconcile one genuine nonempty saved export against its original records.
   Confirm identification, severity, revision and status mapping with the operator.
   Only synthetic data exercised the nonempty lifecycle in this review.
2. Compare a real remediation with its independent check and obtain reviewer
   sign-off. Keep the report private. A zero-row export and a passed fixture
   cannot substitute for this step.
3. Before relying on broader automation, reconcile the older Codex skills with
   [published operations](../architecture/mcp.md#tools). This command does not
   restore retired MCP planning or launch operations.
4. For shared operation, establish authenticated input custody, concurrency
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
both full validation runs. The generated delivery receipt applies only to
its matching worktree.
