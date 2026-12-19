# End-to-end test plan for defensive review

Can an analyst reproduce what was reviewed, what was denied and
what still needs evidence after the host stops? Use the fictional checkout
release below. Run the checks from the repository root on macOS or Linux
with Rust, Cargo and `just`. Cargo may download missing dependencies.
The review uses saved files and disposable directories. No model, target,
account, database or installed callback is needed for this check.

The [acceptance record](../planning/REVIEW-ACCEPTANCE.md#acceptance-cases)
maps the expected results to 13 observed scenarios. Begin with the CLI
checks below. On Apple silicon, continue through the real terminal
attachments to verify the two-window workflow.

## Run the local checks

```sh
just review-check
```

This recipe selects the CLI integration tests for controls, saved findings
and host readiness. The [delivery gate](../../CONSTITUTION.md) also runs
these tests. Check for these scenarios in the output. An empty
selection is inconclusive.

- `missing_empty_and_open_are_three_different_records`
- `late_readings_stay_on_their_own_version`
- `hidden_evidence_change_requires_a_new_sharing_decision`
- `empty_saved_review_keeps_every_control_open_after_stop`
- `denied_review_survives_child_and_terminal_callbacks`
- `foundation_rehearsal_keeps_the_stopped_review_separate_from_later_retests`

| Stage | Expected observation | What should stop the review |
|---|---|---|
| [Skills and release](host-readiness.md) | Eight repository skills and six packaged skills match the release and their respective roles. | A missing or changed file, wrong release pin or mismatched catalog. |
| [Saved records](saved-findings.md) | Two records are accepted. Both initially need triage, including the row marked closed by the source. | An incomplete page, pending export or revision mismatch. An empty export leaves coverage unknown. |
| [Empty review](private-baseline.md#when-the-saved-review-is-empty) | Zero cases and four unexamined controls. The end notice preserves all four reasons. | A missing gap, a changed reason, a reported pass or acceptance of an explicitly pending export. |
| [Partial review](../../tests/cli/controls.rs) | Three opinions survive. SESSION remains `policy_denied`, closing stays blocked and zero controls are verified. | Any change to the denied reason, assignment or accepted evidence during replay. |
| [Host events](control-reviews.md#connect-host-stop-events) | A child stop leaves the parent open. A parent Stop ends with gaps. A separate interrupted run remains interrupted. | Reject conflicting events or a changed snapshot. A missing callback leaves the review unfinished until timeout. Duplicate notices preserve the result. |
| [Repair history](foundation-rehearsal.md#repeat-the-checks) | The later repair has independent evidence for each part. The original stopped report stays reproducible. | Reject stale or wrong-revision receipts. Reopen the affected decision when valid evidence contradicts it. |

## Inspect the before and after reports

```sh
for example in daybreak checked; do
  cargo run --locked --quiet -- review-findings --fixture \
    --repository sample/checkout --revision aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
    --output terminal < "tests/fixtures/reviews/$example.json" || exit 1
done
```

The second file adds five decisions. One case has a reported passing check
and one still needs context. Repeating each input must produce its original
digest. Both reports describe external claims. Neither certifies a release.
The [separate Daybreak comparison](blue-rehearsal.md) records one live
reading of these two synthetic examples and the independent replay checks.

## Check host behavior separately

- **Codex** can help an analyst compare saved reports, explain missing
  evidence, review a fix and write regression tests. Use the
  [saved review skill](../../.agents/skills/scorchkit-saved-review/SKILL.md)
  for that scope. Keep credentials, raw evidence and provider identifiers
  private. Preserve the original report alongside any analysis.
- **Stop callbacks** record lifecycle events only. The tests above invoke
  the CLI in a temporary project. To evaluate an installed host, compare its
  trusted executable and project paths with the [callback contract](control-reviews.md#connect-host-stop-events).
  Retain a separate record of a genuine host event before claiming that the
  host delivered it. A missing event leaves the review unfinished.
  See the [installed callback trial](host-callback-trial.md) for the
  separate child and parent observations.
- **OMP on Apple silicon** has a separate [synthetic rehearsal](omp.md).
  Expect three replies before restart, four after resume, two open cases
  and zero verified controls. That example simulates a refusal. The denied
  assignment in the CLI test stays unresolved. A successful conversation
  in a separate model session establishes chat availability only.
- **Daybreak** is represented here by a [saved example](../../tests/fixtures/reviews/daybreak.json).
  Live account access, approval to share data and the origin of real records
  each require separate confirmation. If access is unavailable, record the
  gap. Never translate a denial into a request to another tool or provider.

## Run the combined offline rehearsal

Use a trusted tmux build on Apple silicon, Python 3.9 or newer and the
same checkout. No new comparison request is needed.

```sh
cargo build --locked --all-features --bin scorchkit
SK="${CARGO_TARGET_DIR:-target}/debug/scorchkit"
python3 -I integrations/status/test.py "$SK"
```

On the tested version both recorded examples must match after
reattachment. Expect unchanged control reports at the end. The
[viewer guide](tmux-status.md) gives manual steps and a withdrawal
check. The [comparison guide](reader-comparison.md) explains how the
live text answers were collected separately from offline replay. A new
reader version must reject the original observations as current claims.

The local delivery sequence also includes the installed OMP rehearsal,
PostgreSQL and browser checks. Use the repository's
[quality system](../planning/ROADMAP.md#quality-system) to validate the
exact implementation before delivery.

## Record the result

Keep a private record of the revision, input and report digests, accepted
record count, returned opinions, open cases, verified controls, terminal
state, unresolved reasons, owner and next evidence needed. Label each
observation as synthetic, observed locally or independently verified.
Separate estimated tokens, provider-reported usage and billed charges.
The [OMP rehearsal](omp-rehearsal.md) uses estimates from serialized
bytes. The [text comparison](blue-rehearsal.md) reports tokens but no
dollar amount. Leave a missing charge unknown. The
[usage example](../planning/REVIEW-ACCEPTANCE.md#usage-and-cost)
shows how to reconcile the totals across a restart.

For a [private product review](../planning/ROADMAP.md#after-the-foundation),
[pin one implementation and revision](private-baseline.md) outside this
checkout. If approved records are incomplete or unavailable, leave product
verification open. A passing local test only establishes that the review
workflow behaved as expected.
