# Share the status of one saved review

Use `review-status` to answer three questions offline. How many cases
are still open? Which controls lack proof? Did each reader agree with
the saved result? It accepts a private document on stdin, repeats the
[control review](control-reviews.md) and produces a small view for an
approved audience. It works with both readers disconnected.

## Try the two fictional records

From the checkout root, build the CLI and inspect a private preview.
These commands use a POSIX shell and jq. Use the target directory of
your build if it differs.

```sh
cargo build --locked --bin scorchkit
SK="${CARGO_TARGET_DIR:-target}/debug/scorchkit"
A=tests/fixtures/controls/status-empty.json
B=tests/fixtures/controls/status-panel.json
"$SK" review-status --fixture --preview < "$A" |
  jq -r '.view, .screen, .approval_id'
```

The preview contains private comparison values. Only the candidate
`screen` and its JSON equivalent `view` are intended for display. Read
the proposed text, confirm the recipients and check permission for this
version. To display the example, enter the approval ID from that preview
when prompted by `read`.

```sh
read -r APPROVED
"$SK" review-status --fixture --approve "$APPROVED" --output terminal < "$A"
```

To compare B, preview and approve B separately. Reusing A's approval on
B must produce no stdout. Omit `--output terminal` for the approved JSON.

| Observation | [A](../../tests/fixtures/controls/status-empty.json) | [B](../../tests/fixtures/controls/status-panel.json) |
|---|---|---|
| Saved and open cases | 0 and 0 | 2 and 2 |
| Processing | Unknown | No results pending |
| Session | Ended with gaps | Unfinished |
| Panel | Absent | Four replies and a closing opinion |
| Verified controls | 0 of 4 | 0 of 4 |
| Next step recorded by the reader | Supply proof | Review the open case history |

B preserves the input for the [simulated conversation](omp-rehearsal.md).
A calendar date records the source day only. A has no observation time.
Neither the time of display nor a successful replay fills that gap.

When the original is inaccessible, the following explicit document
previews **Record unavailable** with unknown counts. A malformed or
unapproved document produces an error and no view.

```sh
printf '%s\n' '{"schema":"scorchkit.review-status/v1","record":null,"observed_at":null,"readings":[],"usage":[]}' |
  "$SK" review-status --fixture --preview | jq -r .screen
```

For two windows, follow [the tmux walkthrough](tmux-status.md). Each
attachment requires a fresh sharing decision.

## Establish identity privately

Use only permitted records. Before sharing, reconcile the original
implementation, product revision, plan, evidence and any terminal notice
as in the [baseline procedure](private-baseline.md). Preserve the private
input and comparison values outside this checkout.

- Replace `record` with the original `review-controls` request, including
  any saved Stop in `stops`. Supply the source observation as `null`, a
  calendar date or an RFC 3339 timestamp. Positive display numbers from
  1 to 65535 stand for a revision and a snapshot. Allocate new numbers
  when either changes. Keep the mapping private.
- For a real record omit `--fixture`. Supply `--expect-plan` and
  `--implementation` with the independently accepted plan ID and checked
  SHA-256 of the reader release. The host checks the installed bytes.
  The CLI binds the supplied digest. Repeat any trusted `--issuer-key`
  and all current `--revoked-producer` options on each read.
- Compare `snapshot_id` privately with the latest accepted snapshot.
  Use `--current` with that independent reference in **both** commands.
  A match displays `current`, a mismatch displays `historical` and an
  omitted reference displays `unconfirmed`. The CLI has no live source
  of freshness. A stale reference can give a stale comparison.
- The approval ID binds the original input bytes, reference, snapshot,
  JSON and exact screen. The preview includes `screen_sha256` for an
  independent display check. Both hashes are comparison values. They
  cannot identify the approver, confer permission or revoke prior copies.
  Recheck consent before redisplaying even a historical view. Withhold
  the view if permission changes. Never automate approval from a preview.

Keep prompts, private paths, session IDs, reports, credentials and
free-form opinions off the shared screen. The application only projects
counts, normalized times, numeric labels and a fixed vocabulary. Labels,
times and counts can still be sensitive. The input limit is 1 MiB and the
output limit is 32 KiB. A record without a saved export shows unknown
case counts even if a control plan exists.

## Compare attributed readings

Use the same approved summary for each reader. Record their conclusions
separately. The following fictional row goes in `readings`. Replace the
placeholder with the private snapshot ID to which it belongs.

```json
{
  "snapshot_id": "<private snapshot ID for B>",
  "role": "manager",
  "state": "simulated_reply",
  "observed_at": null,
  "claims": {"open_cases": 2, "verified_controls": 0, "release_approved": false}
}
```

Each role, `manager` or `independent`, can occur once. An omitted role is
absent. Use a timestamp when known. A `client_reply` reports an observed
answer without attesting the backend identity. A `simulated_reply` identifies
a rehearsal. Both require the three claims. An unknown open count is
`null`. A disagreement appears beside that reader. Even two agreeing
opinions cannot supply missing evidence or approve a release.

For other states supply `claims` as `null`. Distinguish `listed`,
`requested`, `chat_only`, `declined`, `refused_without_reason`,
`policy_denied`, `unavailable`, `interrupted`, `timed_out`,
`budget_exhausted` and `failed`. Retain any original explanation in
the private record. No alternate request follows. Keep a late response
with its original snapshot and use the latest reference to display it as
historical. Adding a reading changes the approval ID and leaves the
underlying snapshot unchanged.

## Reconcile usage

One row in `usage` can describe the closing cumulative count for B.

```json
{
  "snapshot_id": "<private snapshot ID for B>",
  "reader": "panel",
  "source": "simulation_estimate",
  "session": 1,
  "period": 1,
  "sequence": 2,
  "counters": {"input": 11052, "output": 317, "charge_microusd": 0}
}
```

- Record up to 64 samples for `panel`, `manager` or `independent`.
  Keep `simulation_estimate`, `client_estimate`, `client_report` and
  `billing_statement` separate. Token fields and charges are whole
  numbers from 0 to 4294967295. One micro-USD is a millionth of a dollar.
  Set an unknown charge to `null`. Optional `cached_input` and
  `reasoning_output` are subsets of the totals.
- Use positive private session, counter period and sequence numbers up
  to 65535. Within a period, an identical repeated sample counts once.
  Conflicting values at one sequence are rejected. A decrease in a total,
  a subset or its remainder makes that group's totals and changes unknown. Establish a new period only
  when the source confirms the reset.
- Totals sum each period's last observation. Changes sum last minus first
  only if every period has two samples. Adding the first observation
  from B, 7,665 input and 214 output tokens at sequence 1, gives a change
  of **3,387 input and 103 output tokens**. Estimates and bills retain
  their own labels. See the [cost rules](../planning/REVIEW-ACCEPTANCE.md#usage-and-cost).

The [public CLI checks](../../tests/cli/controls/status.rs) exercise these
distinctions under `just review-check`. The formal report can always be
read independently using `review-controls` with the original trust inputs.
