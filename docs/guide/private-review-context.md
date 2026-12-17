# Keep private reviews replayable

The [control reader](control-reviews.md) accepts two optional annotations.
A retention preview explains why a human should pause cleanup. A local
advisory comparison helps a reviewer order already matched cases. Neither
can grant an action or alter evidence, severity, applicability, a repair
decision or a Stop. Keep the exact source documents alongside each report.

## Try the local example

The [example packet](../../tests/fixtures/controls/context.json) contains
three inventory descriptors, one synthetic saved package match, two local
bulletins and a deliberately partial retention inventory. No service or
additional program is required by the reader.

```sh
umask 077
work=$(mktemp -d)
packet=tests/fixtures/controls/context.json
scorchkit review-controls --fixture < "$packet" > "$work/current.json"
scorchkit review-controls --fixture --output html < "$packet" > "$work/current.html"
jq '.retention, .advisory_context.by_case, .workflow.next' "$work/current.json"
```

The catalog explicitly lists the advisory in the newer snapshot. Review
priority moves from `baseline` to `elevated`. The original case still needs
review. The inventory contains only two of the three retained artifacts.
The preview lists `active_review`, `incomplete_inventory` and
`inventory_mismatch`. Nothing is removed.

To repeat the earlier comparison or inspect expiration, change copies
of the optional annotation.

```sh
jq '.advisory_context.snapshots |= .[:1]' "$packet" |
  scorchkit review-controls --fixture > "$work/earlier.json"
jq '.advisory_context.as_of = "2026-12-16T00:00:00Z"' "$packet" |
  scorchkit review-controls --fixture > "$work/expired.json"
jq '.advisory_context.by_case[] | {priority, reason}' "$work"/*.json
```

At the expiration boundary priority is `unknown`. Reopening the earlier packet
with the original observation date reproduces that view. Pinned evidence and
signed decisions remain identical across all three reports.

## Redact before distributing

The same [private-text filter](../../src/controls/privacy.rs) normalizes note
rationales, earlier opinions, reassignment reasons, closing summaries and
inventory labels before IDs are derived. JSON, the visible HTML and its
embedded record therefore agree. An artifact name appears as a digest.

- Recognized sensitive assignments and ambiguous Unicode direction or
  zero-width markers suppress the whole line. A path separator, including
  a backslash or a percent-encoded slash, suppresses the path token and
  everything after it so spaces in a filename cannot leak the suffix.
  Use plain words such as “two of four” in review prose. A slash in a
  fraction or URL can also trigger this conservative rule.
- Keep long-form originals, author mappings and raw evidence in approved
  private storage. Use short, safe labels and neutral reason text. This
  filter cannot detect every secret. Project names, dates, hashes, host
  labels and other identifying metadata still make both exports private.
- If a previously unmasked value is now removed, the derived note or Stop
  identity may change. Retain the prior record and review a fresh snapshot.
  A stale response must never be spliced into that snapshot.

The [privacy scenarios](../../tests/cli/controls/context.rs) check a second
redaction pass and compare the embedded record with the JSON response.
The [retention research](../research/frameworks-and-models.md#samugit83redamon)
explains why unfinished work matters.

## Interpret a retention preview

The optional `retention` object describes **this review’s artifact descriptors**.
It is a dry run. It cannot enumerate files, prove custody or delete data.

| Input | Meaning |
|---|---|
| `total`, `complete` | Count declared by the inventory source and whether all pages arrived. |
| `artifacts` | Up to 128 distinct lowercase SHA-256 values, including earlier versions still cited in history. |
| `other_active_reviews` | Independent count of other active reviews that need these records. Null or omitted means unknown. |

The reader compares every digest with the retained input set. Empty, missing
or different records, inconsistent counts, unfinished work and unknown
activity hold the review. A terminal interruption or outstanding case also
keeps the hold. A trusted Stop can change the session reason only. If the
declared work is satisfied and every check agrees, the preview says
`manual_review`. The owner must still apply the actual retention policy.
`deletion_authorized` is always false.

## Compare a dated local catalog

Use the [advisory annotation](../../src/controls/advisory.rs) only for a case
that **already cites an exact package association**. The host verifies
the catalog and original match. This is a consistency check on saved data.
It never queries a provider, converts an inventory count into a finding or
decides whether an advisory applies.
[Advisory research and limits](../research/specialized-tools.md#mukul975cve-mcp-server)

1. The source record must already have evidence equal to the SHA-256 of the
   compact JSON array
   `["scorchkit.package-match/v1",artifact,citation,package_sha256,advisory_sha256]`.
   These are the current inventory digest, the [count citation](control-reviews.md#export-a-private-review)
   and two identities from the original association. The count must be
   positive. The example uses hashes of the UTF-8 strings `sample-widget@1.0`
   and `example-catalog-07`. Never change existing evidence to manufacture
   a match.
2. Supply `advisory_context.as_of` and up to 128 distinct `matches` rows
   carrying `case_id`, `artifact`, `package_sha256` and `advisory_sha256`.
   The derived `match_sha256` must equal the saved case evidence. Replaced
   inputs and unmatched records are refused.
3. Supply zero, one or two `snapshots` in chronological order from the same
   named source. Each includes `source`, `published_at`, `valid_until` and up
   to 256 distinct `entries` with `advisory_sha256` and boolean `listed`.
   The host supplies the freshness window. Future publications and invalid
   intervals are rejected. Use UTC timestamps. Sorting entries by advisory
   digest and hashing the canonical pair
   `["scorchkit.local-bulletin/v1",snapshot]` yields `snapshot_sha256`.
4. Both editions are evaluated at the specified time. The latest explicit
   listing yields `elevated`. An explicit negative yields `baseline`. A
   missing edition, absent entry or expired bulletin yields `unknown` with
   the reason. An older positive cannot fill a newer gap.

Archive the dated inputs and digest independently. The snapshot digest
describes the normalized supplied data. It cannot authenticate a publisher
or detect omission of an entire earlier packet.
