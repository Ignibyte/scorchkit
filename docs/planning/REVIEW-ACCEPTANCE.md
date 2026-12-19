# Acceptance record for defensive review in tmux

**19 December 2026 · 13 of 13 fictional scenarios passed locally.**
Both clients answered both examples. All 12 structured claims matched
the saved reports. After the model sessions ended, both windows still
showed the same approved information. The readings changed no decision.

Start with the [offline replay](../guide/reader-comparison.md#replay-without-contacting-a-model)
or the [tmux walkthrough](../guide/tmux-status.md). The
[roadmap](ROADMAP.md#defensive-review-in-tmux) assigns responsibility.
The [product decision](ROADMAP.md#after-the-foundation) remains open.

## What the operator should see

The examples below concern the same fictional checkout at Git revision
`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`. They describe **different
reviews**. A matching commit alone cannot identify the right report.

| Question | A. Empty saved review | B. Completed OMP conversation |
|---|---|---|
| Which record? | [Inventory with empty history](../guide/private-baseline.md#when-the-saved-review-is-empty) and an end notice | [Rehearsal](../guide/omp-rehearsal.md) after the closing opinion |
| When was it observed? | The fixture supplies no observation time | 19 December 2026, exact time unreported |
| What is synthetic? | All records and the notice | The saved records and simulated specialist and closing replies |
| What did the reader accept? | Zero saved cases. Processing status unknown. No visible runs. | Two saved cases. Both remain open. |
| Who replied? | No specialist round in this example | Four specialists and a separate closing reviewer |
| What is verified? | Zero of four controls. All four unexamined. | Zero of four controls. All four unexamined. |
| What ended? | The review session ended with gaps. | The closing reviewer replied. The decision still awaits evidence. |
| What does the operator need? | Evidence for each control. The export cannot establish that any check ran. | Evidence for each control and a disposition for each open case. |
| Who later read the approved summary? | DeepSeek in OMP at 18:41:02 UTC and Codex at 18:41:28 UTC | DeepSeek in OMP at 18:41:37 UTC and Codex at 18:41:45 UTC |

If the source is unavailable, display **Record unavailable**. Leave its
counts unknown. Showing the zeros from A would incorrectly suggest that
the operator had supplied an empty record.

### Example answers to the operator

**“The review ended. Can we close it?”** For A, the end notice preserved
four unanswered controls. No result established a pass. For B, the
reviewers finished their commentary. Two cases still need attention and
none of the four controls has independent proof.

**“What changed after the restart?”** In B the first three opinions
survived. SESSION supplied the outstanding opinion in the resumed
simulation, and the separate reviewer returned a closing summary.
The number of verified controls stayed at zero. The
[denied assignment example](../guide/defensive-review.md#run-the-local-checks)
is a separate record. Its original denial remains unresolved.

## What belongs in the shared view

| Information | Source | Display rule |
|---|---|---|
| Identity | Approved implementation, product commit, control plan, review snapshot and checkpoint where present | Show an approved label for the product revision and another for the snapshot. Confirm the full matching records privately. |
| Observation | Source date, observation time and permission to share this version | Show when the data was observed. Never substitute the time a window opened. Mark missing time or uncertain freshness explicitly. |
| Cases and controls | Saved review, `session.open_cases`, `coverage` and `session.outstanding` | Show case counts, control outcomes, exclusions and outstanding reasons separately. |
| Progress | `handoff` when present, `session.state`, `workflow.decision` and `workflow.next` | Distinguish an unanswered role, a returned opinion, a terminal event and a verified result. |
| Interpretation | Operator-approved manager summary and optional independent reading | Attribute each reading to its source and snapshot. Keep differences visible. Neither reading changes the record. |
| Usage | Simulation totals, client usage record or billing statement | Label the source, units, period and whether the figure is estimated, reported or billed. |

The view works without an active model session. Show only
what the operator approved for each audience. Keep raw evidence, prompts,
transcripts, paths, credentials, identifiers and the mapping from display
labels to original records out of both views.
If a summary cannot be shared safely, withhold it and show the reason
locally. A new snapshot requires a new sharing decision.

## Availability and responses

An operator needs to know whether a reader was available, whether it
answered and which record the answer describes. Keep these observations
separate from authorization to share data.

| Evidence available | What to report |
|---|---|
| Only a catalog entry or enabled setting | Listed or requested. No response observed. |
| A conversation on unrelated data | Chat observed. No reading of this snapshot. |
| A response for another snapshot | Historical reading. Keep it beside the original version. |
| A response for the approved snapshot | Name the reader, observation time and any limits on confirming the model or program. |
| A refusal, denial, timeout or interruption | Preserve the specific outcome. If no reason was supplied, say so. |

An independent reading is optional for inspecting a record. To accept
the combined workflow, compare both readers on examples A and B. For
each example, both readers must see the same approved summary. A
simulated reply cannot qualify a live provider.

## Usage and cost

The [four observed readings](../guide/reader-comparison.md#usage-for-the-four-observed-turns)
used 1,219 input and 257 output tokens in OMP, and 16,743 input and 95
output tokens in Codex. Charges are unknown. The earlier observations
below cover different work. Keep these figures separate.

| Existing observation | Input tokens | Output tokens | Meaning |
|---|---:|---:|---|
| [OMP before restart](../guide/omp-rehearsal.md) | 7,665 | 214 | Estimated tokens after five simulated attempts |
| [OMP after closing](../guide/omp-rehearsal.md) | 11,052 | 317 | Cumulative estimate after seven attempts, including the first five |
| [Separate Codex comparison](../guide/blue-rehearsal.md) | 10,096 | 121 | Client-reported tokens for one independent comparison. The output includes 58 reasoning tokens. No charge was reported. |

The last two OMP attempts added **3,387 estimated input tokens and 103
estimated output tokens**. The simulator made no billable model requests.
The Codex comparison used different inputs. Leave that turn's charge
unknown until a billing record supplies it.

Keep source identifiers, session identity and counter period keys private. Within one period,
count a repeated cumulative reading once. Equal counts from separate
sessions are distinct. If a counter decreases, flag the reset and leave
the change unknown until the boundary is confirmed.

For a chat estimate, subtract cached input from total input. Multiply
uncached input, cached input and output by their respective quoted rates
per million tokens, add the three amounts and divide by one million.
Record the quote date and currency. Reject cached counts above total
input. If a required count or rate is missing, leave the estimate
unavailable or label any assumption explicitly.

For rented compute, report billed GPU hours and the hourly rate separately
from any storage charges. Comparing cost per completed review requires
measured throughput for the same workload. Adding overlapping worker
times cannot establish elapsed time or rental cost.

## Acceptance cases

**Release and scope.** The two clients read summaries from the ScorchKit 3.0.0
CLI at `a0930e8`. The terminal checks used the 072 viewer on Apple silicon
with tmux 3.8, including the new replay and the missing-window footer.
Delivery requires a matching receipt after archive. A and B use revision
label 1 and snapshot labels 1 and 2. The [recorded observations](../../tests/fixtures/controls/reader-observations.json)
bind each reply to a fictional snapshot. Source and screen digests are
checked independently. A null record has no snapshot.

**Review and time.** The implementing Codex reviewer ran the public
[CLI scenarios](../../tests/cli/controls/status.rs) at 18:44 UTC and
the [terminal scenarios](../../integrations/status/test.py) at
18:46 UTC on 19 December 2026. The final footer and per-turn comparisons
passed again at 18:50 UTC. The four client times are listed above.
The [072 inspection ledger](pipeline/completed/review-acceptance.notes.md) records the independent reviews. Each row
inherits this release, date and review scope. All cases passed locally.
The result covers the local build only.

| Case and input | Required outcome | Observed result and check |
|---|---|---|
| 1. Neither model present, null, A and B | Distinguish missing, empty and nonempty. | Unknown, zero and two open cases respectively. Both records reproduced offline in `missing_empty_and_open_are_three_different_records`. |
| 2. Two windows, A and B | Match revision, time, source, counts, gaps and decision. | Both actual pane captures matched the same approved bytes. The two interpretations kept separate labels in `recorded_readings`. |
| 3. Both readers answer, A and B | Compare each claim and flag even a shared mistake. | Each reader matched all six expected values. In a separate adverse example both false approvals were flagged by `late_readings_stay_on_their_own_version`. |
| 4. Detach and reattach, A and B | Clear both screens and histories. Redisplay only after fresh permission. | `reattach` observed two read-only attachments with empty panes between them. The original approval, claims, usage and decision reproduced. |
| 5. One window missing, B and historical A | Keep the surviving review and distinguish earlier readings from a live peer. | `loss` removed each window in turn. The surviving footer marked the peer unavailable and previous readings historical. An absent reply stayed absent. |
| 6. New review at the same commit, A then B | Keep the earlier reading with A. | Comparing A to B marked A historical. Moving A's reply onto B failed. A changed artifact also required new approval with identical visible counts in `hidden_evidence_change_requires_a_new_sharing_decision`. |
| 7. Revision, policy or implementation changes, plan variants | Prevent an old conclusion appearing current. | Old pins failed or labeled the comparison historical in `prior_approval_does_not_transfer_across_observations_or_scope`. |
| 8. Independent reply missing, declined, denied, interrupted or timed out, B | Keep each outcome and the other reader's work. | `outcomes_and_absent_readers_cannot_supply_an_opinion` retained every reason, including a refusal without an explanation. No alternate request was made. |
| 9. Manager disagrees, annotated B | Keep the disagreement and the recorded decision side by side. | `compared` showed both erroneous fields, kept zero controls verified and retained the independent denial. |
| 10. Child finishes first, denied panel variant | Leave the parent open and preserve existing gaps through duplicate Stop events. | The [host scenarios](../../tests/cli/controls.rs) distinguished child and parent turns. Repeated notices preserved the same checkpoint and denial. |
| 11. Private text or approval withdrawn, A, B and a partial panel | Keep private data off both screens. Withhold current and historical copies after withdrawal. | `partial_panel_proof_and_exclusions_survive_redaction` filtered the private marker. `withdraw` closed the server after blank readback. A wrong approval emitted no view. |
| 12. Partial or repeated usage, B | Preserve unknown and zero separately. Count cumulative samples once. | The usage checks reproduced 3,387 and 103 additional tokens, counted separate sessions and detected resets even when a subset grew faster than its total. |
| 13. Shared view unavailable, A and B | Preserve the complete local report. | `interruptions` checked an interrupted client, undersized terminal and unexpected extra pane. The two original `review-controls` reports matched byte for byte after all display trials. |

## Evidence needed for release

Run `just review-check` for the reader and host callbacks. On Apple
silicon, run the [terminal rehearsal](../guide/tmux-status.md#check-the-workflow-offline)
for the two clients and the archived observations. These checks require
no model credentials. A fresh provider qualification requires separate
approval for the audience and content, observed replies to both examples
and a new evidence record. An offline replay cannot establish that a
provider is still available.

Delivery requires `just validate` before archive and again after it.
Check `bash bin/pipeline.sh receipt` against the exact local worktree.
The [quality system](ROADMAP.md#quality-system) requires the installed
OMP rehearsal and both real tmux attachments in the Apple silicon lane.
Keep the receipt, private inputs, actual session identities and
supporting records outside Git. A skipped or unobserved case stays open.

The [simulated OMP restart](../guide/omp-rehearsal.md), the separate
[callback trial](../guide/host-callback-trial.md) and the
[earlier text comparison](../guide/blue-rehearsal.md) remain useful
component evidence. They cannot supply product control proof.
