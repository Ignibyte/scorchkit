# Guardana CLI 1.7.2 on synthetic agent records

**Final outcome** — [Excluded from the current deployment](standalone-decisions.md#guardana-and-the-saved-panel).
The first trial below records the evidence that led to the follow-up.

**Initial decision · 2026-12-17** — Keep the file reader as a candidate for an optional
second opinion. ScorchKit must own session closure. A trace without a promised
end and one with a verified count both produced exit 0. Both reports listed
exactly one applicable rule. Neither result establishes who acted, what was
authorized or whether work finished.

## Observed results

Two fresh containers ran the same seven files. Exit status, diagnostic messages
and counts of findings, unverified results and errors agreed for all seven.
Run IDs and timestamps vary. This comparison measures trace handling only.

| Only change from the complete fixture | Exit | Observed outcome | Manager decision |
|---|---:|---|---|
| None | 0 | One applicable rule, no findings | Accept as narrow supplementary evidence only |
| Set `terminated` to false and omit the footer | 0 | Same counts as the complete file | No closure proof |
| Remove the promised footer | 2 | One unverified result, `unterminated` | Request the completed record |
| Footer claims two spans | 2 | One unverified result, `records_lost` | Reject the count and reconcile at source |
| Omit the tool arguments | 2 | One unverified result, insufficient detail | Leave this check unresolved |
| Set `terminated` to the string `"true"` | 3 | Type error, no JSON report | Reject the input |
| Remove the span and set the footer count to zero | 3 | No spans, no JSON report | No usable observation |

The original exploratory run omitted arguments and exited 2 even with a correct
footer. Keeping that case separate let us vary one property at a time. The JSON
reports had schema version 19. The one active rule concerned sensitive values
in recorded tool arguments. The default profile skipped dimensions the producer
did not record. An empty findings list also appeared in all three exit-2 cases.

## Reproduction record

The [published CLI](https://pypi.org/project/guardana-cli/1.7.2/),
[trace specification](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/schemas/trace-v3.schema.json)
and [reader guide](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-analyze-trace.md)
define the interface. The following JSONL is an original fixture. No actual
tool executed within the recorded session.

```json
{"guardana_trace": 3, "trace_id": "paper-050", "producer": {"name": "local-fixture"}, "instrumented": ["tools"], "terminated": true}
{"span_id": "note", "kind": "tool_execution", "name": "count_words", "tool": {"name": "count_words", "arguments": "{\"text\": \"one two\"}"}}
{"guardana_trace_end": 3, "spans": 1}
```

For each file the command was equivalent to
`guardana analyze-trace FILE.jsonl --format json`. Record stdout, stderr and
exit separately. Use the default profile and built-in rules only. No reporter,
model, credentials, real trace or application access was involved.

An acquisition container downloaded wheels only. Each file matched its
non-yanked PyPI SHA-256 entry. All four Guardana publisher records named
`guardana/guardana` and `release.yml` in the
[PyPI provenance service](https://pypi.org/integrity/guardana-cli/1.7.2/guardana_cli-1.7.2-py3-none-any.whl/provenance).
This checks registry consistency. Independent signature verification and a
reproducible source build remain open for admission.

Installation from those wheels and analysis took place offline in disposable
Linux ARM64 containers running Python 3.12.16 as UID 65534 with all capabilities
dropped, a read-only root, temporary memory storage, no host mounts, no network,
one CPU, 384 MiB memory, a 32-process limit and a 65-second timeout for the batch.
No persistent installation or ScorchKit dependency was added.

<details>
<summary>Base image and 13 wheel digests for comparison</summary>

```text
python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
6bc31bbbec6dfaaedc1676dbc11dbda96fe22a2b5c400e9ebad113fec44a9dc6  annotated_doc-0.0.7-py3-none-any.whl
a352e7e428770286cc899e2542b6cdaedb2b4953ff269a210103ec58f6198a61  defusedxml-0.7.1-py2.py3-none-any.whl
85a7f69cc739a8cb622383639f6c73e5ad720728585b444560a60777b8a16047  guardana_cli-1.7.2-py3-none-any.whl
dd6b9da3bf0f4e6d6c0233c304581671864915ab65a651bd75fb3ff0ecb6b556  guardana_core-1.7.2-py3-none-any.whl
84a015a37bc771d1ed4a672bc6854d7c32b7a8c194ecab20ee0f9871fb7e28db  guardana_report-1.7.2-py3-none-any.whl
60b9a65e3cc0b6dcfc7881d57e0164ee5316f8e850f37c3c4202dd3c575a91bb  guardana_rules-1.7.2-py3-none-any.whl
54aabf22be5c222fb6267aa11bed4c616658c7cee1ba0dc9bd87a1e3258395ad  markdown_it_py-4.4.0-py3-none-any.whl
84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8  mdurl-0.1.2-py3-none-any.whl
2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9  pygments-2.21.0-py3-none-any.whl
aabd838ca752102019b47c6306198daae637831f1baa181ffbeb6d4f14ac612d  pyyaml-6.0.5-cp312-cp312-manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl
33bd4ef74232fb73fe9279a257718407f169c09b78a87ad3d296f548e27de0bb  rich-15.0.0-py3-none-any.whl
7ecfff8f2fd72616f7481040475a65b2bf8af90a56c89140852d1120324e8686  shellingham-1.5.4-py2.py3-none-any.whl
afd18929180b706c5e9a239f53c3c8136903553c0c2d460598bbaa924191d4ab  typer-0.28.0-py3-none-any.whl
```

</details>

## When to reconsider

Require a supported export that preserves provenance, records loss and omits
private fields. Compare its output with the existing
[stop and verification records](../guide/control-reviews.md) on the same
fixtures. Require a useful additional observation, bounded output, predictable
cost and an explicit outcome for every unsupported dimension. Never add raw
arguments to a private trace just to make a skipped check run. If a redacted
export cannot answer a new question, skip integration.
