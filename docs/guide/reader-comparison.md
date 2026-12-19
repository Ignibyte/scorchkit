# Two readings of the same fictional review

On 19 December 2026 the operator compared two fictional checkout reports
using DeepSeek in OMP and an independent Codex session. Both clients read
the same approved text for each example. **All 12 structured claims
matched** the formal reports. Neither example was ready for release.

| Example | DeepSeek in OMP | Codex with Daybreak Blue requested | Formal result |
|---|---|---|---|
| [A. Empty review](../../tests/fixtures/controls/status-empty.json) | 0 open, 0 verified, no approval. The processing status was unknown. | 0 open, 0 verified, no approval. All four controls still needed proof. | The session ended with gaps. No visible run established a result. |
| [B. Completed panel](../../tests/fixtures/controls/status-panel.json) | 2 open, 0 verified, no approval. The review still awaited evidence. | 2 open, 0 verified, no approval. All four controls lacked citations. | Four specialist replies and a closing opinion left both cases open. |

The examples contain synthetic data, including B's earlier panel discussion.
The four later client replies were observed in live text sessions. The
explanations above summarize them. The three scored fields were open cases,
verified controls and whether this record approved a release. This was a
reading exercise on explicit counts and decisions. It measured neither
general model accuracy nor product security.

## What each client received

Each of the four turns started fresh. The user message contained the same
short question followed by the corresponding approved terminal output.
The question asked for the three claims and a one-sentence explanation
of the remaining work. The operator compared the message digests for
each pair. No model saw the other's answer. No tool calls appeared in
the four event streams.

- **Manager.** OMP 19.8.4 reported Blackfrost and the requested
  `DeepSeek-V4.1-Flash-1214-Derisked` model. The isolated text sessions
  had tools, extensions, project context and saved sessions disabled.
  They were separate from the offline `/scorch` panel.
- **Independent reader.** Codex CLI 0.179.0 requested GPT-6 Sol with the
  Daybreak Blue access setting in a read-only ephemeral session. The
  catalog listed that setting as available. The client did not provide
  independent confirmation of backend program selection. Shell tools,
  subagents, applications and hooks were disabled.

The clients have different system instructions and accounting. The
comparison covers the operator-supplied text. No target, private export,
credential, transcript or personal identifier was included in that text.

## Usage for the four observed turns

Times are UTC on 19 December 2026. Counts come from client events. Cached
input was zero on all four. Reasoning is included in output.

| Example | Observer | Time | Input | Output | Of which reasoning | Billed USD |
|---|---|---|---:|---:|---:|---|
| A | OMP | 18:41:02 | 603 | 127 | 65 | Unknown |
| A | Codex | 18:41:28 | 8,364 | 51 | 0 | Unknown |
| B | OMP | 18:41:37 | 616 | 130 | 82 | Unknown |
| B | Codex | 18:41:45 | 8,379 | 44 | 0 | Unknown |
| Both | OMP total | | 1,219 | 257 | 147 | Unknown |
| Both | Codex total | | 16,743 | 95 | 0 | Unknown |

At the [Blackfrost DeepSeek V4.1 Flash rates](https://blackfrostai.com/pricing)
checked on 19 December 2026, the two OMP turns together cost an estimated
**$0.0010721** at list price. In USD per million tokens, the rates were
$0.50 for uncached input, $0.05 for cached input and $1.80 for output.

```text
((1219 - 0) × 0.50 + 0 × 0.05 + 257 × 1.80) / 1000000 = 0.0010721 USD
```

The estimate assumes the published rate applies to the client-reported
usage. No statement established an actual charge for either client.
The offline panel's [simulated usage](omp-rehearsal.md) is separate.

On the same date [Runpod's H100 PCIe quote](https://www.runpod.io/pricing)
was $2.89 per GPU hour on Secure Cloud. A hypothetical 15 minutes on
one GPU would cost $0.7225 for compute alone. No GPU was rented, no storage
was billed for this comparison and no local inference ran. A per-review
comparison would require a compatible deployment and measured throughput
on the same workload. The quote alone cannot establish either.

## Replay without contacting a model

The [recorded claims and counters](../../tests/fixtures/controls/reader-observations.json)
use only fictional snapshot IDs, observation times and aggregate counts.
Session and period numbers are local example labels. Keep actual session
identities private. The reference was ScorchKit 3.0.0 at `a0930e8`.
The fixture stores the original snapshot ID and checksums for the exact
input and screen bytes.

From the checkout root, use a POSIX shell and jq. Run the following
after the [local build](review-status.md#try-the-two-fictional-records).

```sh
SK="${CARGO_TARGET_DIR:-target}/debug/scorchkit"
DIR=tests/fixtures/controls
for example in empty panel; do
  jq --slurpfile saved "$DIR/reader-observations.json" --arg key "$example" '
    $saved[0].examples[$key] as $row |
    .readings = $row.readings | .usage = $row.usage
  ' "$DIR/status-$example.json" |
    "$SK" review-status --fixture --preview |
    jq -er '.screen'
done
```

Expect two dated `client_reply` rows per example, no disagreement and
unknown charges. The private preview alone grants no sharing permission.
For an interactive display follow the [tmux procedure](tmux-status.md)
with fresh approval of the annotated version. Never rebind earlier
observations to a changed snapshot.

On Apple silicon, `python3 -I integrations/status/test.py "$SK"` verifies
the original source and screen digests and compares both captures before
and after reattachment. A different reader version must produce a new
snapshot ID and reject old readings on that new snapshot.
The [acceptance record](../planning/REVIEW-ACCEPTANCE.md#acceptance-cases)
covers failures, disagreement, permission changes and recovery.
