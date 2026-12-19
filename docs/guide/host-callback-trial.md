# Did the host deliver the callback?

**Observed 2026-12-19 on macOS, Codex CLI 0.179.0.** All three trusted
project callbacks ran in disposable host sessions. A child stopped before
the parent. An interrupted parent stayed interrupted. In every final
replay, two cases remained open, SESSION retained its supplied
`policy_denied` reason and zero controls were verified. The analyst put
that gap in the fixture before registration. The host never received a
request to perform the denied work.

## What the host and reader each observed

| Trial | Host observation | Independent read of the registered snapshot |
|---|---|---|
| Parent alone | The turn completed and the Stop callback completed. | `terminal=true`, `child_observed=false`, `ended_with_gaps`. |
| One child | A single child started and finished. Its SubagentStop callback completed. | `child_observed=true` while `terminal=false`. The registered revision was unchanged. |
| Parent after child | The subsequent parent Stop callback completed. | Both flags were true. The review ended with gaps. |
| Interrupted parent | The host interrupted a fresh turn and the Interrupt callback completed. | `terminal=true`, `child_observed=false`, `interrupted`. |

The child and parent had different turn identifiers. The child completion
notification identified the child thread. The parent registration retained
the first child turn digest and a separate terminal turn digest. Those
digests matched the host notifications. The wait event in this trial
returned no receiver IDs or agent states. A successful wait alone would
not have identified the child.

## How to check another installation

1. Check the [host release](host-readiness.md) and [callback definitions](control-reviews.md#connect-host-stop-events).
   Confirm the exact project root, the trusted executable and the effective
   definitions. Review the [host's trust settings](https://developers.openai.com/codex/hooks/).
   In this trial the configured callback was an earlier pinned build. Its
   definitions matched the current generated form apart from the binary
   path. No trust setting changed.
2. Use a fresh session per trial. Keep the review input outside the model.
   The analyst combined the fictional [panel](../../tests/fixtures/controls/panel.json)
   with the [two saved cases](../../tests/fixtures/reviews/daybreak.json),
   empty remediation decisions and a gap on the issued SESSION assignment.
   There were no specialist opinions. The model received a simple arithmetic
   exercise, independent of the records.
3. Before the turn, arm the synthetic review with its plan ID, fixture flag
   and the session UUID. Observe the actual host lifecycle. In the child
   trial, check the parent registration as soon as the child stops. In
   the interrupt trial, interrupt only the disposable parent turn.
4. Compare the host's completed callbacks with the local receipt. Resume
   twice in separate reader processes with the same input and plan.
   Compare the full panel, input accounting, commentary, remediation,
   handoff, coverage and revision. Verify that each terminal replay
   matches its previous read. Record a missing callback as a gap.
5. Keep session identifiers and local receipts private. Matching digests
   show consistency for this trial. They cannot authenticate the caller
   or establish trust in a different host.

## What can be repeated offline

Run `just review-check` on Unix. The
[CLI callback tests](../../tests/cli/controls.rs) supply synthetic events
directly, including a second child, a late child and an interruption in
a later turn. The first child and the terminal record must remain intact.
These tests require no live agent. Only a fresh host observation can confirm
delivery on another installation.

The [offline OMP panel](omp.md) uses its own restart journal. This callback
trial did not connect the panel to a live model or exercise a product.
