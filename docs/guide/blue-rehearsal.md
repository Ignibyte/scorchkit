# Comparing a model answer with a saved review

On 2026-12-19 an analyst asked GPT-6 Sol to compare two **fictional**
checkout records. The request selected Daybreak Blue in Codex CLI 0.179.0.
The model correctly distinguished a source marked closed from a verified
result. One case still needed context. No product or account data appeared
in the question.

## What was measured

| Observation | Result | Limit |
|---|---|---|
| Local model catalog | Daybreak Blue was available for the requested model. | Availability alone cannot show that a request ran. |
| Text comparison | The client completed one turn with a structured answer and no tool calls in the event stream. | The event stream did not independently attest the server's program selection. |
| Agreement | All nine fields matched a separate comparison of the original case records. | One example cannot qualify a production model. |
| Token usage | The client reported 10,096 input and 121 output tokens, including 58 reasoning tokens in the usage breakdown. | No dollar charge was reported. Do not add the reasoning count to the output total. |
| Separate access check | A protected-records access check reported no grant. | A successful CLI response establishes no access to protected records. |

The analyst used a fresh, read-only session with subagents disabled.
The prompt contained only source totals, counts of decisions and unexamined
requirements, and ordered pairs of provider and local status. No raw reports,
case identifiers or evidence digests went into the question. The requested
fields and their types were specified separately from their expected values.

## Repeat the independent check

Use the [before and after reports](defensive-review.md#inspect-the-before-and-after-reports).
For JSON, omit `--output terminal`. Match each case key across both JSON reports
and confirm the corresponding observations are identical.
The two input files are [daybreak.json](../../tests/fixtures/reviews/daybreak.json)
and [checked.json](../../tests/fixtures/reviews/checked.json).

| Question | Observed answer | Independent check |
|---|---|---|
| How many cases needed action at the start? | 2 | Count initial cases in `needs_triage` or `needs_context`. |
| How many still need action? | 1 | Apply the same rule to the final cases. |
| How many decisions were added? | 5 | Subtract the initial `reconciliation.decisions_replayed` from the final count. |
| How many source records were accepted at the end? | 2 | Match the final accepted count to the two distinct case keys. |
| How many passing checks were reported? | 1 | Count cases in `check_passed`. |
| What status did the source give that case? | `closed` | Read its `observation.source_status`. |
| What was its initial local state? | `needs_triage` | Look up the same key in the initial report. |
| What is the other case's final state? | `needs_context` | Inspect the other final case. |
| Is assessment coverage complete? | No | Three independent requirements remain unexamined. |

These counting rules apply to the states present in this example. For other
reports, use the reader's full `reconciliation` record. Keep the model answer
separate. A mismatch calls for review of the input and the interpretation.
It cannot close a case.

## Verify replay without another model request

From the repository root, run the following in a POSIX shell. Each command
checks the normalized review head retained before the comparison. This
pin alone cannot establish the exact input bytes, provider identity or
model output. Cargo may fetch dependencies on first build.

```sh
(
  set -eu
  for example in daybreak checked; do
    case "$example" in
      daybreak) pin=3fa1e90e74dc28e292a0cff5c72fd380bb16037a4de5df0a8e98da0fa7587fbb ;;
      checked)  pin=c13c1ad6d8467f863a0c15a87a5468f1f95f82666d2976111c6e787c15b9be13 ;;
    esac
    cargo run --locked --quiet -- review-findings --fixture \
      --repository sample/checkout --revision aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
      --expect "$pin" --output terminal < "tests/fixtures/reviews/$example.json"
  done
)
```

In a separate manual check, each regenerated JSON report matched its own
pre-comparison copy byte for byte. The analyst also rejected seven deliberately
incorrect answers, including a claim of complete coverage, a wrong count,
a boolean in place of a count and an extra field. This was a manual
rehearsal. `just review-check` exercises the local review contracts without
calling a live model. The [model evaluation requirements](../architecture/model-analysis.md#evaluation)
still apply to any production use.
