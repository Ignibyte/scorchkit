# Review a private pilot evidence set

**UCSOS is pending.** No private records, product owner approval or live
assessment were part of this delivery. A fictional test verifies the
reader. It provides no evidence about UCSOS. The [local acceptance
matrix](../planning/BLUE-ACCEPTANCE.md) identifies the exact kit tested.

Use the operator CLI from this source revision. The immutable 1.3.16
project kit has its own launcher. The pilot command adds no service,
container, MCP permission, workspace state or provider call.

## Check readiness without opening evidence

```sh
cargo build --locked --bin scorchkit
cli="${CARGO_TARGET_DIR:-target}/debug/scorchkit"
"$cli" review-pilot
```

Expect `pilot=pending`, `audit.input_read=false`, an unresolved verification
and separate holds for local use, live management and distribution. This
is the handoff to use without approval. Missing approval fields also
return pending. A bad signature or expired approval fails before reading
stdin. Avoid redirecting a file into the pending command. The shell
itself would open it.

Use a local regular file for the approved read. On Unix a pipe also
works. The reader checks expiry while waiting and before each chunk.
The input must have one reader. Denials go to stderr with the operation,
decision and whether any bytes were consumed. Keep that audit message
private along with the JSON result.

## Obtain a separate decision from the product owner

The owner or an authorized custodian prepares the exact packet in their
private evidence store. Agree on the project and engagement, source
revision, release build, deployment, environment, applicable controls,
policy version, effective time, trusted issuers and withdrawn producers.
Record what evidence is current for each control, unresolved questions,
their owners, who may see the report and the retention deadline. Exclude
credentials, raw findings, source, logs, host names and personal details.
Keep the packet, approvals, mapping of opaque IDs and reports outside
source control and conversational transcripts.

Pin the owner's **public** Ed25519 key through a separate trusted channel.
Verify that the owner approved the issuer keys and plan IDs independently
of the files. The CLI verifies signatures relative to these supplied
pins. It cannot establish a person's authority, inspect the deployment,
detect an omitted withdrawal or enforce access to a copied report.
Use a trusted clock and a private machine with restricted process listings.
Never supply a private key to ScorchKit.

## Prepare one packet

Use UTF-8 JSON with the following fields. SHA-256 values are 64 lowercase
hexadecimal characters and cannot be all zeroes. Times are UTC Unix
seconds. The complete input limit is 1,536 KiB. Each control document
is limited to 512 KiB before base64 encoding. Preserve the exact bytes.

| Field | Owner-approved value |
|---|---|
| `schema` | `scorchkit.pilot/v1` |
| `fixture` | Boolean. True only for an explicitly fictional rehearsal with `--fixture`. Both embedded records must use the same mode. |
| `deployment_sha256`, `environment_sha256` | Separate digests of the retained deployment record and environment description. |
| `captured_at` | Positive timestamp of the evidence cut, at or before the current time. |
| `retain_until` | Retention deadline at or after the expiry of read permission. |
| `recipients` | One to sixteen distinct SHA-256 references to approved recipients in the private register. |
| `current` | A record for the current release with purpose `release_review` and `release_sha256`. |
| `change` | Optional object with `case_id`, `scope_id` and the earlier record as `prior`. Use the two SHA-256 IDs from the accepted repair history. |

Each record contains exactly these four fields.

| Field | Meaning |
|---|---|
| `document_base64` | Standard padded base64 of the original [controls/v1 request](control-reviews.md), including its signed checks and any retained history. |
| `plan_id` | Independently retained plan digest binding the project, engagement, policy, controls, revision and any declared build. |
| `issuer_key` | Standard base64 of the 32-byte Ed25519 issuer public key. |
| `revoked_producers` | List of withdrawn producer IDs from that plan. Use an empty array when none have been withdrawn. |

For a genuine change, use the same project and engagement in both
records. Keep the original report and signed, scoped retests in the
earlier record. The repair revision must match the new release revision.
The owner must check that the deployment, build and environment apply to
the retests. The signed repair scope establishes only the selected case
and revision. It cannot satisfy another control or certify a deployment.

## Read and acknowledge

The owner signs these literal UTF-8 bytes with Ed25519, replacing
placeholders and adding no spaces or newline.

```text
scorchkit.pilot-scope/v1:<mode>:<packet_sha256>:<until>
```

Use `private` or `fixture`, the SHA-256 of all packet bytes including any
trailing newline, and the exclusive expiry as decimal Unix seconds. Use
standard padded base64 for all signatures and public keys. Keep read
times short. The approval can be replayed for the same packet until it
expires. Recheck authorization independently on every use.

Only after approval, use the following pattern with a previously
verified binary, a protected input file and a new file in an approved
private directory. The example assumes private mode. Supply `--fixture`
on both runs for a fictional packet signed in fixture mode.

```sh
set -eu
umask 077
set -C
set -- review-pilot --owner-key "$owner_public" --expect-set "$packet_sha256" \
  --until "$until" --approve-scope "$scope_signature"
"$cli" "$@" < "$packet" > "$private_dir/review.json"
```

Check the exit status and the JSON state. An expired, altered, invalid
or oversized input cannot produce an accepted report. The report is
bounded to 128 KiB. Keep the private original and compare the document,
plan, owner, issuer, check and evidence digests on replay. Read
`original_decision` together with `current_coverage`, withdrawals,
disputed controls, missing replies, open cases and the next requested
evidence. A null case count means no case history was supplied. Only
verified current passes count as established. Check the exclusion
reasons separately. A `declared_workflow` with no next step can still
leave missing controls or unknown history on the `owner_review` list.
Compare each opaque part's receipt IDs with the selected scope. The
`history_head` covers all earlier cases, including unrelated decisions.
An unresolved, partial, stale, late or reopened retest cannot establish
independent confirmation.

Have the product owner compare the current facts, gaps, scope, evidence
date and recipient list with their private register. Record a named owner
and due date for each remaining question. A separate acknowledgment
signs the following literal message using the same owner key and the
returned `report_id`.

```text
scorchkit.pilot-report/v1:<report_id>
```

```sh
"$cli" "$@" --confirm-report "$report_signature" \
  < "$packet" > "$private_dir/acknowledged.json"
```

The ID covers the canonical report before adding `report_id`,
`owner_confirmation`, `pilot` and `audit`. Replay both commands and
compare scope and citation IDs. Private review moves from `awaiting_owner`
to `review_acknowledged`. A rehearsal always says `fictional_rehearsal`.
Retain the original approvals and verify them by rerunning the reader.
A copied status string proves nothing. A changed packet or expiry needs
fresh signatures. Follow the approved retention and deletion procedure
for all copies and backups.

## Decisions held on 22 December 2026

| Decision and accountable role | Required evidence to resume |
|---|---|
| UCSOS review • product owner | Exact signed evidence set and separate report acknowledgment. Any claim of a corrected case also needs genuine independent retests for every declared part. |
| Local deployment • operator | Approved version, host and deployment, reviewed data retention and recipients, independent backup of the original project identity and storage, restore rehearsal, rollback point and explicit approval. The ARM64 rehearsal used disposable data. |
| Live manager • product owner | Permission for the provider and exact data, approved client and model identity, and independently observed live tool receipts. The local host tests used no live model. |
| Distribution • release maintainer | Qualified native builds and inventory, trusted release signatures, matching delivery receipt, rollback procedure and explicit permission to publish. AMD64 remains unqualified. The existing 1.2 channel is unchanged. |

Record any later decision in the private register with the exact version,
scope, authorizing person, date, evidence and rollback owner. The command
never grants rollout permission. Stop on an expired or withdrawn approval.
No project migration is needed to return to the prior operator CLI.
