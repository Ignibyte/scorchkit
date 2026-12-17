# Review security controls offline

Use `scorchkit review-controls` to declare what you need to establish
before examining saved evidence. The command reads one JSON object on
stdin. It does not load project configuration, fetch a URL, open a project
database, invoke a model or start an assessment.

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
The host supplies a stop record. ScorchKit never installs hooks or
launches another session. Keep both the source document and returned
report privately. The reader has no session store.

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

## Export a private review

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
