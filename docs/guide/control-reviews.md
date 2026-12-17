# Review security controls offline

Use `scorchkit review-controls` to declare what you need to establish
before examining saved evidence. The command reads one JSON object on
stdin. It does not load project configuration, fetch a URL, open a project
database, invoke a model or start an assessment. Only explicit host
registration and replay use local checkpoint storage.

## First run

From the repository root with a current binary on your path, try the
[synthetic release policy](../../tests/fixtures/controls/plan.json).

```sh
scorchkit review-controls --fixture < tests/fixtures/controls/plan.json
```

The output includes a normalized `plan`, its `plan_id` and `coverage` for
each declared control. All four questions start unexamined. For a real
review set `fixture` to false, omit the flag and use confirmed project
metadata. The tool cannot authenticate the supplied policy or grant any
permissions. Keep private input files and independently retained digests.

## Policy contract

| Field | Meaning |
|---|---|
| `schema` | `scorchkit.controls/v1` |
| `project` | Two public identifiers in the form `owner/name`. Each uses 1–80 ASCII letters, digits, dots, hyphens or underscores. Use aliases if necessary. |
| `engagement_id` | Nonzero UUID identifying the approved context. |
| `revision` | Full, nonzero, lowercase 40-character Git revision. |
| `policy_version` | Positive integer. Increment when the policy changes. |
| `purpose` | `release_review` or `control_review`. |
| `fixture` | Boolean, matching the presence of `--fixture`. |
| `controls` | One to four unique objects with `id` and an optional explicit `exclude` reason. |

| ID | Evidence requested | Only accepted exclusion |
|---|---|---|
| TENANT | Recorded allowed and denied decisions | `single_tenant` |
| SESSION | Recorded sign-out behavior | `stateless` |
| AUDIT | Attribution, completeness and redaction results | `no_admin_changes` |
| BUILD | Inventory bound to a specific release | `no_release` |

An exclusion remains visible. The plan identity binds the criteria,
policy version, purpose, fixture marker, exclusions and scope. Declaration
order has no effect. Supply `--expect-plan` with a separately approved
plan ID to reject a different plan. It does not pin the evidence itself.
A plan covers only declared controls. It never certifies the application.

The optional `artifacts` array accepts up to 128 metadata records. Each
has a short `name` identifier, a lowercase nonzero `sha256` and a `kind`.
Supported kinds are `cargo_lock`, `npm_lock`, `spdx`, `cyclone_dx`,
`empty_findings`, `source`, `control_test`, `build_provenance` and `other`.
These records cannot satisfy a control by themselves. Keep secrets, raw
evidence and commands out of the document.

Input is limited to 512 KiB. Output is limited to 2 MiB. Invalid input
returns a nonzero exit with no partial report. See the
[saved findings guide](saved-findings.md) for the separate Daybreak
projection and case history format.

## Interpret input matches

Run the same example with [inventory descriptors](../../tests/fixtures/controls/inputs.json).
The report keys `inputs.records` by content digest. Each record lists its
declared format, the SHA-256 of its name, a compatible reader if known and
a reason for each control. Use one descriptor per digest. Two files named
`package-lock.json` can describe distinct inputs.

`inputs.source` and `inputs.inventory` answer different questions. An SPDX
descriptor can select the inventory reader while source is still missing.
Matching a format neither parses the original file nor proves it came from
a particular build. A candidate needs a saved result. An unsupported name
never invokes an installed program.

## Evaluate saved control results

The [worked example](../../tests/fixtures/controls/cases.json) uses synthetic
check results and a disposable signing identity. Only the public key is
retained. Never trust this example key for a real review.

```sh
scorchkit review-controls --fixture \
  --issuer-key "$(cat tests/fixtures/controls/issuer.pub)" \
  < tests/fixtures/controls/cases.json
```

The SESSION check reports failure despite a passing suite summary. TENANT,
AUDIT and BUILD have complete passing cases signed by the example issuer.
Omit the key to see the verification gaps. This result describes statements
by that issuer. It cannot establish whether the issuer actually ran a test.

For a real review, confirm the public key through an independent channel.
When reviewing a particular build, add its `release_sha256` to the policy
before pinning the plan. Each of up to 128 `checks` contains a `claim`
and optional standard-base64 Ed25519 `signature`. The claim includes
`plan_id`, `evidence` (artifact digest), `control`, `build`, `inventory`,
`summary` and a `cases` array. Outcomes are passed, failed or skipped.
Use null for absent build and inventory references. BUILD requires both
a build and a retained inventory. Other controls use a control_test record
with null inventory. Build and plan must match the review exactly.

| Control | Required cases |
|---|---|
| TENANT | allow, deny |
| SESSION | sign_out |
| AUDIT | attribution, completeness, redaction |
| BUILD | binding |

The issuer signs the ASCII lowercase SHA-256 of the compact JSON array
`["scorchkit.control-check/v1",claim]` with object keys sorted recursively,
arrays in original order, and both nullable fields present. This digest
also indexes the decision. Use the raw 32-byte public key encoded in
standard base64. An invalid signature cannot verify a pass. Partial reports
never combine into a pass. Failed cases take precedence over summary text.
A reported failure alongside a verified pass is a conflict. Mismatched
reports remain visible but excluded from current decisions.

## Pin producer measurements

Use the [source and producer rules](../architecture/review-evidence.md) when
the origin of the software matters. The reader never opens or executes a
producer. The host must authenticate the measurements before pinning a plan.

1. Add `approved_producers` to the request. Supply up to 32 distinct objects.
   Each contains `identity_sha256`, `executable_sha256` and `rules_sha256`.
   Use nonzero lowercase SHA-256 hex for the verified identity document,
   measured executable bytes and exact rule bundle respectively.
2. Read the plan without checks. Compare `plan.approved_producers` with the
   approved measurements. Retain the agreed `plan_id` outside the request.
   The map key is the canonical SHA-256 of
   `["scorchkit.producer/v1",descriptor]` using the same encoding as the claim.
3. Include that key as `producer_id` in the signed claim. Replay with
   `--expect-plan` and the independently selected `--issuer-key`.
   A missing or unknown producer fails the import. Without an approved set,
   omit the producer field entirely. Earlier v1 signatures keep their meaning.
4. Supply `--revoked-producer ID` for **each** current withdrawal on every
   replay, including a host resume. The option requires a pinned plan. The
   reader has no global revocation store. Unknown and duplicate entries fail.
   Inspect `revoked_producers` for affected check IDs and `coverage` for current
   decisions. The signed historical check is still available. Review a new
   snapshot after a withdrawal. An old Stop cannot close it.

For example, after a fixture issuer has signed the measured check, use
the public key, trusted plan and revoked ID from independent records.

```sh
scorchkit review-controls --fixture --expect-plan "$plan" \
  --issuer-key "$public_key" --revoked-producer "$producer" < signed.json
```

Compare `observations.by_artifact` with the check and opinion IDs. Two people
citing the same file add two opinions and one cited artifact. The count of
verified controls comes from current coverage. A cited but rejected check
can explain an open question without increasing that count.

## Coordinate specialist replies

The optional [specialist round](specialist-review.md) gives each applicable
control a dedicated skill. It records model replies in the same commentary
ledger as other opinions. Existing requests can omit the panel. Pending
reviewers or a missing closing response keep an ended round open for follow-up.

## Compare interpretations

The [opinion example](../../tests/fixtures/controls/opinions.json) contains
a model's interpretation of an inventory and a human reviewer's objection.
Both cite the same BUILD input. Run it with `--fixture` and compare
`commentary.disagreements` with `coverage`.

Add up to 128 `notes` to a copy of the original input. Each needs the
accepted `plan_id`, declared `control`, an `evidence` digest in the input
list, a pseudonymous `author_sha256`, `origin` (human or model), `role`
(inventory, policy or verification), `opinion` (supports, disputes or
needs_context) and a one-line `rationale` of up to 512 UTF-8 bytes.
Use sanitized text. Built-in redaction is a precaution and cannot identify
all confidential material.

Attribution is supplied metadata. The reader does not authenticate an
author, contact a model or send a note to a provider. Disagreements group
different opinions about the same control and digest. They persist even
if one author is a model. The commentary has no vote in a control decision.

## Record a session ending

Without a notice the report always shows `session.state` as unfinished.
The host supplies a stop record. The optional [Codex adapter](#connect-codex-stop-events)
can capture it across processes. For manual replay keep both the source
document and returned report privately.

1. Review the report and retain `session.revision` independently. This
   digest covers the normalized evidence, decisions and commentary.
2. On a host notification, add `stops` to a copy of the original input.
   Each notice contains a nonzero UUID `id`, that accepted `revision`
   and a `reason` of ended, interrupted or timeout.
3. Replay with the original trust options. Compare the checkpoint ID and
   revision when reopening. Retain the final report separately. A digest
   checks consistency and cannot authenticate the host or prevent deletion.

The [stopped example](../../tests/fixtures/controls/stopped.json) records
one end notification with missing citations and a BUILD disagreement.
The state is ended_with_gaps. Interruptions and timeouts preserve the
same unresolved list. A session ending never certifies the product.
At most 32 identical deliveries of one terminal notice are allowed.
A changed review, reason or event ID requires reconciling the original
record. The reader rejects conflicting or stale notices.

## Independently review a recorded change

This optional section takes an original [saved finding projection](saved-findings.md)
with its events. The existing reader replays the case first. Project,
engagement, fixture label and assessed revision must match the plan.
Each decision refers to the resulting case ID and current change. A
different remediation requires a fresh review of the new history.

```sh
scorchkit review-controls --fixture \
  --issuer-key "$(cat tests/fixtures/controls/verifier.pub)" \
  < tests/fixtures/controls/remediation.json
```

In the [worked review](../../tests/fixtures/controls/remediation.json),
the author's confirmation remains insufficient. An independent reviewer
then confirms the change. A later failed check reopens it. The original
provider status, source events and all three judgments remain visible.
The other case still needs context. `session.open_cases` counts both.

For actual use obtain the verifying authority's public key from an
independently authenticated release process. The authority must verify
both identities, prevent aliases and check the underlying result before
signing. Never accept a trust key from a report. This version uses one
issuer per invocation. Keep reviews with different issuers separate.
The signature establishes that the selected authority made the statement.
ScorchKit cannot establish the signer's organizational independence,
authenticate the source history on its own or detect truncation without
a separately retained expected head.

- Set `remediation.review` to the original input to review-findings.
  Use `remediation.decisions` for up to 256 ordered records containing
  `claim` and `signature`. Begin with an empty list to inspect the
  `source_head`, current cases and their change references.
- The claim binds `plan_id`, `parent`, `case_id`, `change`, fix `revision`,
  `author_sha256`, `reviewer_sha256`, fresh `evidence_sha256` and
  `result` (passed or failed). Identities use a common pseudonym scheme.
  The first parent is the source head. Subsequent parents are the previous
  decision IDs. Preserve the resulting `head` independently after each edit.
- The decision ID is the canonical digest of
  `["scorchkit.fix-review/v1",claim]`. Use the same Ed25519 encoding as
  for control reports. Every supplied decision needs a valid signature.
  A failing result requires a new revision even if the same revision later
  receives a positive assessment. Control coverage stays separate.

## Verify part of a repair

A repair can address multiple independently testable properties. Define those
properties with the owner before requesting a retest. Keep the original saved
input, JSON report, approved plan, exclusions and each receipt in separate
immutable records under host custody. Preserve the expected history head
separately to detect an omitted receipt.

The following builds a **new synthetic example** based on the worked case.
Use the existing event history and start an empty verification chain for this
example only. Do not remove decisions from a real review.

```sh
umask 077
work=$(mktemp -d)
scorchkit review-findings --fixture --repository sample/checkout \
  --revision aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  < tests/fixtures/reviews/daybreak.json > "$work/original.json"
original=$(shasum -a 256 "$work/original.json" | awk '{print $1}')
jq '.controls[3].exclude = "no_release" |
    .remediation.decisions = []' tests/fixtures/controls/remediation.json > "$work/base.json"
plan=$(scorchkit review-controls --fixture < "$work/base.json" | jq -er .plan_id)
jq --arg original "$original" --slurpfile base "$work/base.json" '
  .remediation.decisions[0].claim as $fix | $base[0] |
  .remediation.repairs = [{
    case_id: $fix.case_id, change: $fix.change, revision: $fix.revision,
    author_sha256: $fix.author_sha256, original_report_sha256: $original,
    fixed_at: "2026-12-10T10:00:00Z", parts: ["server_state","client_state"]
  }]' tests/fixtures/controls/remediation.json > "$work/repair.json"
scorchkit review-controls --fixture --expect-plan "$plan" < "$work/repair.json" |
  jq '.remediation.repairs, .plan.controls.BUILD.exclude'
```

For a real review, authenticate the original and pin the approved plan
independently. Obtain the SHA-256 of the initial `review-findings` **JSON output
including the trailing newline** before adding decisions. The reader reconstructs
that original from the retained observations with no reviewer events. Use the
same reader version and keep the original bytes. A reformat or a changed source
can produce a different digest. The plan pin covers the assessment revision,
purpose, controls and exclusions. The repair separately names the fix revision.

Each case can declare one repair with 1–16 distinct part names, at most 256
parts across the request. Use short stable tokens beginning with a lowercase
ASCII letter followed by lowercase letters, digits or underscores, at most 48
characters. Do not put private details in names. Record the exact change,
author, revision and time. Parts are sorted before hashing. The `scope_id` is
the canonical digest of
`["scorchkit.repair-scope/v1",plan_id,source_head,scope]`.

For a scoped case, the independent authority adds this object **inside** each
signed fix claim. Replace the placeholder with the verified scope ID. The
existing signature and parent rules apply to this entire claim.

```json
{
  "retest": {
    "scope_id": "<scope_id>",
    "part": "client_state",
    "checked_at": "2026-12-11T08:00:00Z"
  }
}
```

Supply timestamps in UTC with a `Z` suffix. The reader normalizes timestamps
before hashing. Retests of one repair must be in nondecreasing order starting
at the recorded fix time. The authority checks the clock and the underlying
evidence. The offline reader can check order only.

The report shows `checked` for distinct parts with signed receipts and
`confirmed` for the subset with independent passing evidence. An author-only
pass cannot confirm a part. One independently confirmed part out of two yields
`partially_confirmed`. The case stays open. A failure reopens the case and
that part while preserving results for other parts. A later pass on the same
revision cannot erase that failure. A fresh revision requires a new review.
The [integration example](../../tests/cli/controls/repairs.rs) covers all of
these states and verifies the original report byte for byte.

## Export a private review

See [private review context](private-review-context.md) for redaction,
read-only retention holds and dated local advisory priority.

```sh
umask 077
scorchkit review-controls --fixture --output html \
  < tests/fixtures/controls/inventory.json > report.html
```

Open the file locally. The [example](../../tests/fixtures/controls/inventory.json)
shows three package counts, an empty findings page and four unanswered
questions. Expand **Complete review record** for the same data returned by
the default JSON output. The page uses no scripts or external assets.
Both formats include project metadata and reviewer text. Keep them private.

- Optional `counts` rows bind an inventory `artifact` digest to a
  nonnegative 32-bit `packages` count and a `citation`. Supply one row per
  counted digest and a sanitized, single-line `label` of 1–128 UTF-8 bytes.
  The reader trims and redacts the label. The citation is the lowercase
  SHA-256 of `inventory/v1:<kind>:<digest>:<count>` in UTF-8 with a decimal
  count and no newline. This checks consistency with the recorded inventory.
  It cannot establish who produced the count or what was tested.
- Optional `replacements` rows name `prior` and `current` artifact digests
  of the same kind. Retain both descriptors. Chains must have no branches,
  merges or cycles. Follow links from the old input to affected checks and
  notes. A dependent pass becomes `needs_reassessment` and a previous
  failure remains visible. Keep that history and start a new review with
  current evidence to establish a fresh result. Recheck the snapshot digest
  before recording a new stop.

## Follow the review workflow

Every report includes `workflow`. The rule version and sorted work lists
make the next decision reproducible. Each pass evaluates the current
records once. There is no automatic retry, model call or tool dispatch.

1. Confirm the project, purpose and revision. Pin the accepted plan.
2. Inspect `inventory` by digest. Keep superseded inputs for history.
   A compatible format still needs a count and citation.
3. Read the provider history and each saved case. Check any claimed change
   against the separate remediation decisions.
4. Read each control's state and next evidence request. Reopened cases and
   failed or conflicting checks take priority. The remaining order is missing
   counts, open cases, disagreements and missing control evidence. Ties use
   case or artifact digest order and then declared control type order.
5. Read `decision` together with `next`. An interrupted or timed-out review
   stops there. The next action describes work for a later review. An
   unfinished review with complete proof can be ready to close. A terminal
   session can still have gaps, including an all-excluded policy. Only
   applicable, declared controls can be satisfied. Source availability,
   provider coverage and counts are separate observations.

## Connect Codex stop events

On Unix, start from a trusted project root. Run a trusted ScorchKit binary
from a stable absolute path. Inspect its generated configuration first.

```sh
scorchkit review-hook --print-config
```

Add the generated definitions once to the project's `.codex/hooks.json`.
Preserve other hooks. The command embeds the binary and root paths. Use
[Codex hook review](https://developers.openai.com/codex/hooks/#review-and-trust-hooks)
to review and trust those definitions in the host. Regenerate them when
moving the executable or root. Leave global configuration unchanged.

Within the host session, use the same plan and input for registration
and replay. For a signed review also supply the same issuer key both times.
The example uses a saved real review in a private location.

```sh
scorchkit review-controls --expect-plan "$PLAN_ID" \
  --arm-session "$CODEX_THREAD_ID" < "$INPUT"
# After the host turn ends, replay the identical document.
scorchkit review-controls --expect-plan "$PLAN_ID" \
  --resume-session "$CODEX_THREAD_ID" < "$INPUT"
```

- The session UUID pins one snapshot to the next terminal callback. A
  repeated registration returns the existing state. A different snapshot
  needs a separate session. Keep the original UUID for later replay.
- `SubagentStop` records a child observation only. `Stop` records an end.
  `Interrupt` preserves interruption. Duplicate events have no further
  effect. A conflicting terminal reason in the same turn is rejected.
  The callback cannot request another turn. Later turns cannot replace
  the terminal result.
- With no callback an open registration remains unfinished. The first
  access after one hour records a timeout. If the directory is busy, retry
  the identical event. No worker runs in the background.
- The local `.scorchkit-stops` directory must be private to its owner.
  Preserve original review data separately. Store the returned snapshot
  and checkpoint hashes independently if tampering by a local writer matters.
  Host event data cannot verify a caller's identity. Do not mix inline
  stop records with session flags. To disable callbacks remove only these
  three definitions and reopen the host.

## Reconcile Daybreak history

Use the [read-only host workflow](../../.agents/skills/scorchkit-daybreak-review/SKILL.md)
for a requested project. The host retrieves results through the signed-in
Daybreak connector. The review engine reads only the saved projection.

Add optional `remediation.collection` alongside `review` and `decisions`.
This is a minimal example of the structure for empty pages. Replace all
illustrative values with verified references from the retained records.

```json
{
  "repository": "sample/checkout",
  "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "repository_id_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "history_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
  "findings_sha256": "3333333333333333333333333333333333333333333333333333333333333333",
  "findings_total": 0,
  "outside_revision": 0,
  "next_cursor": null,
  "repository_scans": [],
  "commit_scans": []
}
```

Hash the exact UTF-8 repository ID and retained history and findings
bytes. `findings_total` must equal scoped cases plus findings proven to be
outside the revision. The finding projection has its own cursor and
count checks. The history cursor must be explicitly null. Include up to
256 distinct runs across both arrays. Each has `id_sha256` of its exact
UTF-8 provider ID, a full `revision` and `status` of completed, queued,
running, failed, canceled or unknown. Use unknown for unmapped statuses.
The summary counts only matching revisions and retains all supplied runs.
Hashes bind supplied records. They cannot authenticate the provider,
detect an omitted page by themselves or certify security coverage.
