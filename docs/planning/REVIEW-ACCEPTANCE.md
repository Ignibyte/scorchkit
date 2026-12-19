# Acceptance plan for defensive review in tmux

**Proposed workflow.** The operator should be able to open a saved
summary, see which questions remain unanswered and compare two readings
of it. The [roadmap](ROADMAP.md#proposed-defensive-review-in-tmux) assigns
responsibility for each step. The combined workflow has no acceptance
result yet.

## What the operator should see

The examples below concern the same fictional checkout at Git revision
`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`. They describe **different
reviews**. A matching commit alone cannot identify the right report.

| Question | A. Empty saved review | B. Completed OMP conversation |
|---|---|---|
| Which record? | [Inventory with empty history](../guide/private-baseline.md#when-the-saved-review-is-empty) and an end notice | [Rehearsal](../guide/omp-rehearsal.md) after the closing opinion |
| When was it observed? | The fixture supplies no observation time | 19 December 2026, exact time unreported |
| What is synthetic? | All records and the notice | All records and model replies |
| What did the reader accept? | Zero saved cases. Processing status unknown. No visible runs. | Two saved cases. Both remain open. |
| Who replied? | No specialist round in this example | Four specialists and a separate closing reviewer |
| What is verified? | Zero of four controls. All four unexamined. | Zero of four controls. All four unexamined. |
| What ended? | The review session ended with gaps. | The closing reviewer replied. The decision still awaits evidence. |
| What does the operator need? | Evidence for each control. The export cannot establish that any check ran. | Evidence for each control and a disposition for each open case. |
| Was there a separate Daybreak reading of this snapshot? | None recorded | None recorded |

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

The proposed view must work without an active model session. Show only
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

| Existing observation | Input tokens | Output tokens | Meaning |
|---|---:|---:|---|
| [OMP before restart](../guide/omp-rehearsal.md) | 7,665 | 214 | Estimated tokens after five simulated attempts |
| [OMP after closing](../guide/omp-rehearsal.md) | 11,052 | 317 | Cumulative estimate after seven attempts, including the first five |
| [Separate Codex comparison](../guide/blue-rehearsal.md) | 10,096 | 121 | Client-reported tokens for one independent comparison. The output includes 58 reasoning tokens. No charge was reported. |

The last two OMP attempts added **3,387 estimated input tokens and 103
estimated output tokens**. The simulator made no billable model requests.
The Codex comparison used different inputs. Leave that turn's charge
unknown until a billing record supplies it.

Keep the source, session and counter period private. Within one period,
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

These are proposed checks for a future authorized rehearsal using
fictional data. Each row states the result required for acceptance.

| Situation | Required observation |
|---|---|
| Neither model is available | A missing record displays unknown counts. A shows zero cases. B shows two open cases. Both saved records remain readable. |
| Both windows show the same snapshot | Revision, observation time, source label, counts, gaps and decision agree. Each interpretation is labeled separately. |
| Both readers answer | Compare each claim to the formal report. If both readers incorrectly claim the review passed, retain the recorded gaps and flag both errors. |
| The operator detaches from a session and reattaches | Recheck sharing permission before displaying the saved view. If approval still holds, the same record and opinions remain visible. Reattachment creates no new work, usage entry or decision. |
| One window is missing | Show its last observation as historical, or unavailable if there is none. The other window retains the review without implying the missing reader replied. |
| A newer review uses the same Git commit | The previous summary is historical. A late opinion stays with its original snapshot. |
| The product revision or plan changes | The earlier conclusion cannot appear current. An unmatched result stays separate. |
| A second reading is absent, interrupted, declined, denied or timed out | Each outcome is distinguishable. The original reason and completed work survive. No alternate request follows. |
| A model disagrees with the reader | Show the disagreement beside the recorded outcome. A claim of approval cannot close a case or satisfy a control. |
| A child stops before its parent | Child completion leaves the parent open. A later terminal notice retains existing gaps. Duplicate notices have no further effect. |
| A record contains private text or sharing permission changes | Exclude private text from both views. Withhold current and historical summaries that no longer have approval. Preserve the original private record. |
| Usage is partial or repeated | Missing charges stay unknown, explicit zero remains zero and repeated cumulative totals count once. |
| The shared view is unavailable | The original local report remains readable. Its decision and history are unchanged. |

## Evidence needed for release

For each case, record the tested release, fixture, snapshot, observation
time, expected result, observed result, reviewer and disposition. Keep
sensitive supporting material outside the checkout. A skipped or
unobserved case remains open.

The [OMP rehearsal](../guide/omp-rehearsal.md) demonstrates a real host
restart with simulated replies. The [callback trial](../guide/host-callback-trial.md)
demonstrates host lifecycle events. The [text comparison](../guide/blue-rehearsal.md)
demonstrates one answer on a different pair of fictional records.
These observations cover separate components. Acceptance still requires
evidence from the combined view and a [delivery receipt](ROADMAP.md#quality-system)
for the exact release. A product decision has its own
[evidence requirements](ROADMAP.md#after-the-foundation).
