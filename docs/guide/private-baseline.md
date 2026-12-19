# Pin a private review to one implementation

Before comparing two reports, establish which product, revision and policy
each one describes. A product can have several implementations with the
same name. Keep a separate record for each. An older review can explain
what happened at that revision. It cannot clear today's release.

## What to keep privately

| Record | Check before relying on it |
|---|---|
| Product boundary | Match the implementation, repository identity, full commit, engagement and deployment boundary with the owner's retained decision. Check the role matrix, actions, required cases, exclusions and owner of each gap. |
| Original inputs | Keep the original bytes, an inventory with a digest for each file and a separately retained digest of the inventory. Verify the inventory and every file before replay. A matching digest alone cannot authenticate the source. |
| [Control plan](control-reviews.md#policy-contract) | Match the policy version, purpose, controls and independently accepted `plan_id`. Preserve the original format and any issuer, producer and withdrawal records. |
| [Saved review](saved-findings.md) | Match the projection and history to the same repository and revision. Check the engagement on the projection. Retain the accepted review head separately from the plan. |
| [Stopped review](control-reviews.md#connect-host-stop-events) | Preserve the checkpoint, its review revision and the original report. A review revision identifies a snapshot and differs from the product's Git commit. |

Keep the material outside the checkout in an access-controlled location.
Record the date, reader version and executable digest. Check the digest
again before replay. Different builds can reuse the same executable path.
Leave the original files intact and save each comparison separately.
If an input is missing, disputed or from another revision, record
the gap before interpreting any result.
Keep credentials, raw evidence, personal details, paths, provider IDs
and source text out of shared reports and model prompts.

## Check the example plan

Use the [fictional checkout policy](../../tests/fixtures/controls/plan.json)
from the repository root with `scorchkit` on your path. This fixed ID
belongs only to the bundled example.

```sh
(
  set -eu
  pin=5269914ae0a4ec9a6e278c2af76a291a7ddfc7290bdb2e835a2f71a39140839e
  scorchkit review-controls --fixture --expect-plan "$pin" \
    < tests/fixtures/controls/plan.json
)
```

The reader should return that `plan_id` and four `unexamined` controls.
In a copy, increment `policy_version` or change the full revision to a
different valid commit. Run the same check on the copy with the original
pin. Expect a nonzero exit and no report. Check the unmodified file
again. The result should match the first read.

Private documents require `fixture` set to `false`. Omit `--fixture`.
Use `review-controls --expect-plan` for the accepted control plan and
`review-findings --expect` for the saved review head. The latter also
requires the exact repository and commit. Evidence can change under
the same plan, so verify the file digests separately.
Do not accept a replacement pin just because the new document supplied it.
Apply the [issuer and producer checks](control-reviews.md#pin-producer-measurements)
where required. A matching plan establishes the scope of the questions.
Each answer still needs its own evidence.

## When the saved review is empty

Zero open cases can coexist with four unanswered controls. A case count
describes the supplied rows. A control describes an obligation in the
accepted plan. Ending the session preserves both.

Run `just review-check` from the repository root on macOS or Linux. Find
`empty_saved_review_keeps_every_control_open_after_stop` in the output.
The [test](../../tests/cli/controls.rs) combines the fictional
[inventory](../../tests/fixtures/controls/inventory.json) with the
[empty history example](control-reviews.md#reconcile-review-history).

| Observation | On first read | After the end notice |
|---|---|---|
| Saved cases | 0 | 0 |
| Visible history | `no_visible_runs` | `no_visible_runs` |
| Unexamined controls | 4 | 4 |
| Session | `unfinished` | `ended_with_gaps` |
| Next step | `supply_proof` | `supply_proof` |

Both supplied cursors are null. The reader cannot tell whether anyone
omitted a page. Processing status is unknown, which the
[reader](saved-findings.md#prepare-a-real-import) accepts only for zero
rows. An explicitly pending export fails. With no visible history,
the records cannot establish whether any checks ran.

Keep the stopped snapshot. To verify a real repair, obtain a complete,
nonempty saved review, the original case evidence, the change revision
and an independently authenticated [result for that repair](control-reviews.md#verify-part-of-a-repair).
If any part is missing, leave that decision open. A simulated repair
can demonstrate the workflow only.
