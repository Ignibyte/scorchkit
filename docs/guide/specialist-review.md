# Coordinate a specialist round

For an interactive walkthrough, use the [OMP rehearsal](omp.md). The private round instructions below describe the general reader contract. The OMP fixture accepts only its bundled synthetic records.

Use [scorchkit-manage-review](../../.agents/skills/scorchkit-manage-review/SKILL.md)
to conduct one round on saved records. The CLI validates the roster and
responses offline. The host chooses authorized sessions, checks the actual
bytes, obtains the opinions and keeps the private audit trail. The existing
six plugin workflows and MCP catalog are unchanged. These skills live in
the repository. A host without skill discovery can read the linked files.

## Give each role a question

| Assignment | Skill | Review question |
| --- | --- | --- |
| TENANT | [Tenancy](../../.agents/skills/scorchkit-review-tenancy/SKILL.md) | Which allowed and denied outcomes demonstrate organization isolation? |
| SESSION | [Session](../../.agents/skills/scorchkit-review-session/SKILL.md) | Does protected access end after sign-out in the same context? |
| AUDIT | [Audit](../../.agents/skills/scorchkit-review-audit/SKILL.md) | Are the expected events present, attributable and redacted? |
| BUILD | [Build](../../.agents/skills/scorchkit-review-build/SKILL.md) | What binds the inventory to the approved release? |
| Closing | [Closing review](../../.agents/skills/scorchkit-review-close/SKILL.md) | Which statements are supported and what is still missing? |

## Try the fixture

From the repository root, use a current binary and a fresh private directory.

```sh
umask 077
work=$(mktemp -d)
cp tests/fixtures/controls/panel.json "$work/request.json"
scorchkit review-controls --fixture < "$work/request.json" > "$work/open.json"
jq '.panel.assignments' "$work/open.json"
```

The [fixture](../../tests/fixtures/controls/panel.json) contains synthetic
descriptors. It needs no agent, product access or credentials. To exercise
the first handoff with an illustrative response, run the following.

```sh
jq --slurpfile report "$work/open.json" '
  .panel.replies = [{
    assignment: $report[0].panel.assignments.SESSION.id,
    control: "SESSION",
    author_sha256: ("1" * 64),
    opinion: "needs_context",
    rationale: "No post-logout observation was supplied."
  }]' "$work/request.json" > "$work/partial.json"
scorchkit review-controls --fixture < "$work/partial.json" > "$work/partial-report.json"
jq '.panel, .commentary, .coverage' "$work/partial-report.json"
```

## Run a private round

1. Confirm the project, engagement, full revision, approved policy and
   [issuer settings](control-reviews.md). Keep a separate accepted plan ID.
   For a real request set `fixture` to false, omit `--fixture` and use
   `--expect-plan "$PLAN_ID"` on every panel call. Keep the same issuer
   settings. Preserve the original input. Edit a copy of the request,
   never the generated report.
2. Add `panel.round_id` with a fresh nonzero UUID and `panel.briefs` with
   exactly one `{control, evidence}` per applicable control. Each evidence
   value is the lowercase SHA-256 of an existing current artifact.
   An artifact may inform multiple questions. Keep excluded controls out.
   A missing record must be collected separately. A sanitized record of
   limited coverage may support a gap assessment. It cannot establish a pass.
   The ledger needs one free note per reviewer within the 128-note cap.
3. Run the reader. Each `panel.assignments` entry has an `id`, `skill`,
   `skill_sha256`, `evidence` and initially null `note_id`. Verify the exact
   skill file and private artifact bytes against their digests. If redaction
   changes the supplied artifact, register the safe excerpt as a separate
   artifact before opening the round. Use only the approved model and
   permitted material. Stop when the host cannot provide
   the requested model or enforce the review limits.
4. Supply the row, role skill, criterion and matching observation to a
   separate reviewer session. Record one reply of the shape above for
   each role. Require the returned control and assignment ID to match the
   assigned session. The host derives a distinct nonzero lowercase
   SHA-256 author pseudonym per reviewer. Preserve the mapping privately.
   Accepted opinions are `supports`, `disputes` and `needs_context`.
   A rationale or closing summary is one nonempty line up to 512 UTF-8 bytes.
   Redact before sharing. Keep replies in `panel.replies`. The reader adds
   normalized model notes to commentary and links them by `note_id`.
   If a specialist explicitly declines, keep the assignment unanswered. Report
   the safe reason or “provider supplied no reason” in the host handoff.
   Distinguish silence, timeout and authorization denial from explicit refusal.
   Do not insert a fabricated opinion or change models.
5. Replay the cumulative request. Unanswered rows keep their IDs as
   replies arrive. The complete set unlocks `panel.closing`. Give that
   assignment to a distinct reviewer with the sanitized opinions and
   formal decisions. Verify the closing skill digest. Append
   `panel.closing` to the **request** with fields `assignment` (the emitted
   closing ID), `author_sha256` and `summary`. The **report** shows this
   under `panel.closing.response`. Withhold closure if the reviewer cannot
   reconcile the evidence. Never copy the generated notes back into the
   base request.
6. Retain the final JSON and optional `--output html` report. Bind the
   [trusted Stop hook](control-reviews.md#connect-host-stop-events) to
   the exact final input before the manager turn ends. Resume with identical
   bytes. An interrupted or timed-out round stays stopped. An early Stop
   leaves missing work visible. Do not wait for a callback to dispatch work.

## Resume an interrupted round

Open the saved JSON or the private HTML export. Read the `handoff` section
before choosing the next reviewer. For example, after two of four replies
the manager could see the following.

```json
{
  "source_records": {"expected":2,"received":2,"accepted":2},
  "assigned": 4,
  "returned": 2,
  "superseded": 0,
  "outstanding": {"AUDIT":"interrupted","BUILD":"budget_exhausted"},
  "closing": "blocked",
  "verified_controls": 0
}
```

- `source_records` carries the declared total, received rows and accepted
  cases from `remediation.review`. A missing export is `null`. A complete
  empty export has three zero counts. A missing page,
  pending results or a count mismatch prevents importing a nonempty review.
- `returned` counts current specialist opinions. `closing` changes from
  `blocked` to `pending` when each role has replied and to `returned` after
  the separate reviewer responds. Independent verification is counted in
  `verified_controls`. The closing reviewer cannot issue proof.
- Each outstanding control starts as `missing`. To explain a missing reply,
  add a row to `panel.gaps` with its `control`, current `assignment` and one
  `reason` of `interrupted`, `failed`, `budget_exhausted`, `refused`,
  `refused_without_reason`, `timed_out`, `unavailable` or `policy_denied`.
  Record only the category in the snapshot. Keep safe explanatory text
  in the private handoff. Silence alone stays `missing`. A stale, repeated
  or already answered assignment is rejected. The host records these facts.
  The reader does not schedule retries, grant time or assign a new reviewer.

Reopen the stopped input unchanged to check the checkpoint. Retain that file.
To continue in a later authorized session, copy the request without the terminal
notice. Preserve the original round, evidence, replies and earlier reassignment
records. Remove the relevant gap when the missing reply arrives. Do not reuse
the old session binding on a changed snapshot.

## Reassign a reviewed role

A replacement can address a disputed interpretation of the **same** source.
A change to the underlying evidence requires a fresh round.

1. Keep the exact prior request. In a new copy remove that role's reply from
   `panel.replies`. Append `{"prior": <the full reply>, "reason": <one line>}`
   to `panel.reassignments`. Remove any old closing response and Stop.
2. Replay the request. Give the new ID to a different reviewer. The ID binds
   the prior assignment, redacted original opinion and normalized reason.
   Retain earlier reassignments in order. Other roles keep their IDs.
3. Add the replacement reply to `panel.replies`. Reusing an earlier specialist
   author or returning the former assignment ID fails. The closing reviewer
   must also be distinct from **all** historical and current authors.
4. Follow `panel.history` by prior note ID to the original and successor
   assignments and the reason. The old rationale, opinion, author and source
   stay in `commentary.superseded`. Only current replies count in disagreement
   and opinion totals. The [artifact index](control-reviews.md#pin-producer-measurements)
   links to both. A changed interpretation never erases adverse formal evidence.

For example, take the partial request from the example above.

```sh
jq '.panel.reassignments = [{
      prior: .panel.replies[0],
      reason: "Review the scope of the original sign-out observation."
    }] | .panel.replies = []' "$work/partial.json" > "$work/reassigned.json"
scorchkit review-controls --fixture < "$work/reassigned.json" |
  jq '.handoff, .panel.history, .panel.assignments.SESSION, .commentary.superseded'
```

A round allows up to 32 reassignments. The 128-note limit must accommodate
all prior opinions plus one current answer per applicable role. Keep the
original inputs under host custody. A standalone replay cannot detect a
history the host omitted entirely.

## Interpret the result

An assignment covers the round, sorted briefs, original normalized
snapshot and the relevant skill bytes. The closing ID also covers all
accepted opinion IDs. Changed evidence, policy, base notes or reviewer
instructions can invalidate responses. Preserve the old record and open
a fresh round when inputs change. A report validates internal consistency.
The host remains responsible for authenticating reviewers and retaining
earlier rounds. The reader cannot detect an omitted earlier file or prove
that a model followed a skill.

The next action can be `collect_specialist_replies` or
`collect_closing_review`. Adverse results, missing inventory counts,
case decisions and disagreements retain priority. Check the panel
itself for pending work even when another action comes first. A complete
round can still end with gaps. Model opinions never clear a control,
sign a test or confer authority. Omitting the optional panel preserves
the earlier snapshot and replay format.
