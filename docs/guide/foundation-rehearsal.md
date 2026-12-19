# Foundation rehearsal

**17 December 2026 · TICKET-059 · Synthetic inputs only**

ScorchKit reproduced the same incomplete review on macOS and Linux. Four
specialists and a separate closing reviewer returned opinions. One of four
controls had a verified pass, two findings stayed open and the terminal
decision was `ended_with_gaps`. An invented repair closed one case and a
contradictory retest reopened it. These are the expected results for the
fixture. They carry no assurance about a product.

The ScorchKit release maintainer ran the manager and checked the retained
record. A separate Linux process verified the fixture expectations and signed
its results with a temporary test identity. The host used separate read-only
sessions for the five opinions. No product issuer, human sign-off or independent
product test is implied. The [release checklist](../planning/FOUNDATION.md#6-foundation-rehearsal)
also requires a matching post-archive receipt.

## What the manager saw

| Stage | Recorded result | Decision |
|---|---|---|
| Intake | The [saved review](../../tests/fixtures/reviews/daybreak.json) for `sample/checkout` at revision `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` had two rows. Both were accepted. One matching synthetic run was complete. | Keep both cases open. |
| Assignments | The manager pinned four skill files and observations to their issued IDs. After two replies, two remained. After four, the separate closing assignment became available. | Count four distinct artifacts and four opinions. Two signed checks referred to two of those same artifacts. |
| Control evidence | TENANT passed the fixture's allowed and denied write checks. SESSION recorded permitted access after sign-out. AUDIT and BUILD had no admissible checks. | Only TENANT counted as verified. The next step remained `review_failure`. |
| Close and restart | The fifth reviewer returned a summary. The manager registered that exact snapshot with the trusted local hook. An actual host Stop ended the turn. Two fresh resumes matched. | Keep three control gaps and two open cases. Replaying the same notice changed nothing. |
| Change | A separate snapshot appended the [recorded change](../../tests/fixtures/controls/remediation.json) at revision `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`, bound the original report and declared two parts. | Start with two open cases. The old opinions and Stop cannot be used for the new evidence. |
| Retest | The fixture issuer checked `server_state` and `client_state` separately. The first pass left two cases open. Both passes left one. A later contradiction reopened only `server_state`. | Two cases open again. The other part stayed confirmed. The next step became `review_new_revision`. Both earlier decisions replayed unchanged. |

The closing commentary suggested history was missing. The manager checked
`remediation.collection.completed` and `workflow.history` again. They showed
one completed run on both hosts. The session input also had a verified issuer
signature. It signed a **failed** check. The role had seen only the observation.
Keep the commentary unchanged alongside the narrower, verified facts. A
successful write-boundary test also leaves read visibility unanswered.

## What was rejected

| Input variation | Observed outcome |
|---|---|
| One row removed or another page indicated | Both stopped with `incomplete export`. |
| Finding repeated, identical artifact listed twice or signed check repeated | Three separate errors for duplicate finding, artifact digest or control report. |
| Replies reused in another round or after the change | Both rejected as stale. |
| Wrong control issuer key | No verified controls. The claimed pass became `unverified` and the reported failure remained. |
| Producer withdrawn | The prior pass needed reassessment. The signed history stayed intact. |
| Retest under another key or with the part edited | Both required a trusted signature and produced no decision. |
| Closing interrupted after four replies | A simulated interruption replayed as `interrupted` with closing pending. It was separate from the actual host Stop. |
| Same Stop delivered twice or applied after removing the closing response | Redelivery was idempotent. The changed snapshot rejected the stale notice. |

## Evidence behind the checklist

The following worktree digests identify earlier **delivery** receipts.
Each linked record identifies its separate pre-archive digest. Both gates
passed 20 checks with zero skips for each row. Ticket 057 needed an unchanged
delivery rerun after an error cleaning up disposable PostgreSQL databases.

| Items | Implementation and verification | Delivery |
|---|---|---|
| 1A | [052](../planning/knowledge/aar/AAR-052-replay-coverage.md) separates [replay and coverage](../../tests/cli/imported.rs). | `d99649cd1933d04dcd9808d46e5952233ee90d5b2d66e51a538bd73be71b7947` |
| 1B–1D | [053](../planning/knowledge/aar/AAR-053-evidence-provenance.md) checks [producer identity, withdrawal, signatures and shared artifacts](../../tests/cli/controls/provenance.rs). | `377c8bafe27a847f1d49370f85dfb890dfe6c42124ac60ca34646ae96fa44523` |
| 2A–2C | [054](../planning/knowledge/aar/AAR-054-specialist-handoffs.md) checks [pending roles, reassignment history and missing pages](../../tests/cli/controls/handoffs.rs). | `233f1c51facf7066d60ebfbb6e2ee1e8ed4c84e5624757ed298d131bd289287c` |
| 3A–3B | [055](../planning/knowledge/aar/AAR-055-repair-scope.md) checks [repair scope, time and conflicting results](../../tests/cli/controls/repairs.rs). | `70188cdf6bad3582131ec05b430bc23a838f9fbc8a2e6a6115f131c5e3b071e3` |
| 3C–3D | [056](../planning/knowledge/aar/AAR-056-private-review-context.md) checks [redaction, retention preview and dated local advisories](../../tests/cli/controls/context.rs). | `7277cd521122f23263553496cf5f284845f1e35f45c62160b2acfe03b86dbb86` |
| 4A–4C | [057](../planning/knowledge/aar/AAR-057-host-readiness.md) checks [file inventory and operation boundaries](../../tests/cli/readiness.rs). | `72e5b2caf2095b956ab2a19a23537c1c4238594dd21751e94e39aaa3b7b4afe5` |
| 5A–5B | [058](../planning/knowledge/aar/AAR-058-standalone-decisions.md) records [both comparisons](../research/standalone-decisions.md). The rehearsal ran without either program. | `1f150075557cc7953652517b8d27f598da0151d970009f758a84b262de4cb9c8` |

The [backlog](../planning/FOUNDATION.md) links the ten design sources to
their acceptance checks. The rationale and primary references are attached to
[producer identity](../architecture/review-evidence.md#producer-identity-and-withdrawal),
[observation counting](../architecture/review-evidence.md#source-identity-and-opinions)
and [the five host boundaries](../architecture/host-readiness.md).

## Repeat the checks

Run the [public CLI regression](../../tests/cli/controls/repairs.rs) in a
checkout with the locked dependencies available.

```sh
cargo test --locked --all-features --test cli foundation_rehearsal
```

This exercises a nonempty export, a failed session check, four fixture
replies, an intentionally incorrect closing opinion, interruption, Stop,
stale records and a signed two-part repair. It reports an unsigned SESSION
failure and omits the hosted TENANT pass and collection history. It uses a
new test key and synthetic notices. It needs no model, credentials or network
access at runtime.

To repeat the earlier hosted foundation workflow, use the [preflight](host-readiness.md),
[manager workflow](specialist-review.md), [trusted Stop](control-reviews.md#connect-host-stop-events)
and [repair instructions](control-reviews.md#verify-part-of-a-repair).
Keep all four controls in the pinned plan. Follow the part-by-part procedure
without adopting the example's BUILD exclusion. Check skill and observation
digests before each handoff. Keep replies, session IDs and observations private.
Never reuse the test issuer for a product.

For the current interactive workflow, see the [OMP guide](omp.md)
and [observed results](omp-rehearsal.md).
The measurements below belong to the earlier foundation run. That run
used opt-in Daybreak Blue sessions with `gpt-6-sol` and
sanitized synthetic records. No tools were used by the reviewers. A clean
installation in disposable directories on each host matched all 23 release
files and the general catalog of 22 operations. The hosts agreed on 12 review
states, six complete HTML files and 13 error or repeat cases. They reproduced
four selected snapshots again in fresh processes. The original JSON report
also matched byte for byte. All six HTML reports rendered offline at 375 and
1280 pixels.

| Measured item | SHA-256 |
|---|---|
| Release manifest | `bdf42652e83b4726c5a10945282935663fae6777eee551710224f984a67a5759` |
| Saved fixture bytes | `6880891291bc899ceb9daa4eb2e54e0aad986b77c105b651bd13129aeac78eb0` |
| Original CLI report | `5ec96ea37ed2740a92dd3c7fe0404cab4aa9d1fe877045d24c8c51030574b697` |
| Approved synthetic plan | `3109d7f286068708f3073ca9b9fc5ed5949fc74c5f82c09f71227c9c2f1b9396` |
| Replayed terminal JSON, sorted compact form | `bd0b92555f1b8b3658b60ec9f287ecd43a7241b17168c54b18b4953ef7e5e337` |

Keep the same plan pin for unchanged policy, scope, revision and approved
producers. New rounds, signatures and Stop notices can change snapshot and
checkpoint identities. Compare the same saved inputs across hosts. The test
key was removed after verification.

## Verify the delivery

The [ticket record](../planning/knowledge/aar/AAR-059-foundation-rehearsal.md)
identifies the pre-archive worktree. In the operator checkout, verify the
default and retained receipts against the archived tree before entering the
[product phase](../planning/ROADMAP.md#after-the-foundation).

```sh
bash bin/pipeline.sh receipt &&
  SCORCHKIT_GATE_RECEIPT="$PWD/target/foundation/059/delivery.receipt" bash bin/pipeline.sh receipt
```

A missing or mismatched receipt leaves the gate open. A new checkout needs
its own delivery validation.
