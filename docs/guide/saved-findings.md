# Review saved findings offline

Use `scorchkit review-findings` to reconcile a saved assessment with review
decisions and existing check results. Supply one JSON object on standard input.
The command works without a plugin, model, project database or provider login.
It prints a report and makes no changes to the source, a project or the provider.

## Try a complete example

From the repository root, use an installed build that includes the command.

```sh
scorchkit review-findings --fixture --repository sample/checkout \
  --revision aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --output terminal \
  < tests/fixtures/reviews/checked.json
```

The [initial export](../../tests/fixtures/reviews/daybreak.json) has two synthetic
items. One already carries the provider status `closed`. Both start in
`needs_triage`. The [worked review](../../tests/fixtures/reviews/checked.json)
adds five decisions. One item has a reported passing check and one still needs
context. The ARTEX review stays open because the evidence is external.

## Prepare a real import

Use an authorized copy of saved records. This adapter takes a
minimal local projection, not an API response containing sensitive text.
Collect all pages for a single repository and revision. In a version 2
findings list, preserve each full provider ID including any source prefix.
Confirm the exact repository and commit from each finding or its assessment
before including it. Do not substitute the latest branch tip or a pull
request number. Keep the original reports private and unmodified.

Use the initial export above as the field reference. Supply these fields only.

| Field | How to fill it |
|---|---|
| `schema`, `fixture` | Use `scorchkit.saved-findings/v1` and `false` for real records. Omit the CLI fixture flag. Synthetic records require both fixture markers. |
| `engagement_id` | Nonzero UUID identifying this local review context. It grants no permissions. |
| `repository`, `revision` | Exact `owner/name` and 40 lowercase hex characters. Supply both again on the command line and in each item. |
| `total`, `offset`, `next_cursor` | The full row count, zero and null after collecting the complete selection. Never discard an outstanding cursor to make an export fit. |
| `results_pending` | False when collection has finished. True is rejected. An unknown flag is allowed only for zero rows and leaves processing status unknown. |
| `items` | One row per distinct provider ID, maximum 128. Empty means no supplied findings. It gives no assurance about testing. |
| `events` | Ordered decisions, initially an empty array. The limit is 512. |

For each item provide the scope above, `id`, `criticality` (info, low,
medium, high or critical), `source` (commit_scan, repository_scan, pr_review
or imported), `status` (new, triaged, in_progress, closed, resolved, open or
unknown), and `evidence_sha256` of the original saved evidence bytes. Use
`unknown` for an unmapped status and retain the exact value in the original.
Keep titles, descriptions, paths, credentials and raw evidence outside this
document. IDs are hashed in the output. Match an item by comparing the SHA-256
of its exact UTF-8 ID with `observation.id_sha256`.

Use a private directory and a new output filename for each decision. For
example, with the verified repository and revision in shell variables, run

```sh
umask 077
scorchkit review-findings --repository "$REPOSITORY" --revision "$REVISION" \
  < saved.json > review-0.json
```

Check the exit status before using the result. JSON is the default. The
terminal view is for a human reader. Each case includes the original severity,
provider status and evidence digest, its independent local state, the proposed
fix revision when known and the most recent verification reference.

## Record and check decisions

Keep the original input. Append decisions to a new copy of its `events`
array. Feed that copy to the same command. The output is a report, not the
next input. Preserve each accepted report's `head` separately. A new decision
must name that exact parent and a case key from `cases`. Each event includes
`reviewer_sha256` for a stable reviewer identifier and `evidence_sha256` for
fresh supporting evidence, such as a review note, a patch record or test
output. Use lowercase, nonzero SHA-256 values throughout.

| Decision kind | When to use it | Result |
|---|---|---|
| `request_context` | An initial item needs more evidence. | `needs_context` |
| `confirm` | Triage an initial or pending item for repair. | `needs_remediation` |
| `remediate` | Supply a new `revision` after confirmation or a failed check. | `needs_verification` |
| `verify` | Supply the exact fix revision, case's `change` digest, `result` and `receipt_sha256`. | `check_passed` or `check_failed` |

A later failed check for the same change supersedes an earlier pass.
A new fix needs a new revision and a fresh check. Earlier evidence stays in
the event list. Each result refers to a saved check, never a command to run.

The receipt digest is SHA-256 of this compact UTF-8 JSON array, without
a trailing newline. Use the original evidence digest from the verification
event and either `passed` or `failed` as the result.

```text
["scorchkit.check/v1","CASE_ID","FIX_REVISION","CHANGE","RESULT","EVIDENCE_SHA256"]
```

For example, verify the worked example's receipt with the following command.
Compare the hash to `events[3].decision.receipt_sha256`.

```sh
jq -cj '.events[3] | ["scorchkit.check/v1", .case_id, .decision.revision,
  .decision.change, .decision.result, .evidence_sha256]' \
  tests/fixtures/reviews/checked.json | shasum -a 256
```

To verify an unchanged copy, pass `--expect "$TRUSTED_HEAD"` with its
independently retained final digest. The command checks the entire chain
before printing. A local digest cannot authenticate the reviewer or issuer,
prove that a test ran, or prevent replacement of an unpinned history. Check
the original artifact, ownership, scope and result independently.

## Interpret the result

An exit status of zero means the record was accepted. Inspect individual
case states for failures. No status in this report closes a canonical
[finding](../architecture/finding-triage.md). The [ARTEX ledger](../architecture/exploration-ledger.md)
keeps supplied claims as hints and independent coverage open. To reopen with
[general MCP](../architecture/mcp.md#tools), serialize `run` and `ledger`
as JSON strings and use `run_digest` and `ledger.identity` as their recorded
digests. Keep the review report for the decision details.

### Compare replay with coverage

The JSON `reconciliation` section and terminal summary answer three questions.

1. **Did the export reconcile?** `source_records` compares the declared total,
   received items and accepted case IDs. An incomplete export fails before
   producing a report. `distinct_source_digests` counts original evidence
   digests separately. Two cases can share a source.
2. **What did the saved history say?** `decisions_replayed` counts decisions
   whose parent, evidence and transitions validated. Supply `--expect` to
   compare the final head with a separately retained digest. Success means it
   matched. With no pin, only internal consistency was checked. The same input
   yields the same report either way.
3. **What remains open?** `by_case` and its total `current_check_claims`
   count one expected result per case. A result for the current change counts
   as received, including a failure. Only a current reported pass counts as
   accepted here. A later failure replaces that pass, and recording another
   change resets its result. `cases_needing_action` counts cases without a
   current reported pass. Context requests and failed checks are subsets.

The worked example replays five decisions on two cases. One current check
reports a pass and one case still needs context. All three independent
requirements remain unexamined, one per case plus the assessment itself.
`independent_unexamined` comes from the ledger. A zero-record export still
leaves the assessment open. Even a fully replayed history of supplied passes
cannot sign off a product.

The command accepts at most 512 KiB and emits at most 2 MiB. A rejected
document produces a nonzero exit and a diagnostic without echoing the input.
A missing record or failed check belongs in the handoff. See the
[local readiness review](../planning/LOCAL-BETA.md) for remaining limits.

Historical `scorchkit.daybreak/v1` snapshots remain readable offline. Preserve their schema and original bytes for replay.
