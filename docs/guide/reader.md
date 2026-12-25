# Ask OMP about a saved review

On Apple silicon, the signed reader opens one saved ScorchKit report in
OMP 19.8.4. Reading a report needs neither the inventory VM nor a model
account. Use the [verified installer](reader-install.md) for first setup.

| Installation | Try the sample | Check an enrolled folder | Open the reader |
|---|---|---|---|
| Standalone reader | `omp sample` | `omp status` | `omp` |
| Reader alongside the [inventory commands](omp-inventory.md) | `scorchkit-reader sample` | `scorchkit-reader status` | `scorchkit-reader` |

The examples below use the standalone command. If the inventory commands
are installed, substitute `scorchkit-reader` for `omp` in the shell examples.

## Use an enrolled project

In an enrolled directory, open the application with `omp`. Check the project
label and selected review before asking a question. The top line also shows
the build and source type. A missing date stays unknown. The next line shows
the revision, snapshot and the freshness of the supplied comparison.

Try these questions in order.

| Question | Result for the sample |
|---|---|
| What is still open in the empty review? | A has zero saved cases. Processing is unknown. All four controls lack evidence. |
| Switch to the panel review. Can we close it? | B has two open cases, four specialist replies and a closing opinion. Zero controls are verified. |
| What evidence is missing? | Each control shows the missing citation. |
| Show source | Read the local status projection for this review. The raw evidence stays private. Use `next` and `back` for additional pages. |
| Switch to unavailable | Missing data produces unknown counts. |
| Switch to B | Return to the two-case record. Use `/quit` to save a normal exit. |
| What changed since I closed OMP? | After reopening, compare the selected source and number of added records with the last normal exit. |

The application only knows the imported records. The [simulated panel](omp.md)
is a separate exercise. Its opinions have no authority to approve a release.

## Ask a live reader

Inside OMP, type `preview manager` for a single interpretation or
`preview panel` for all six. Use `next` to see the whole offer. The host
uses the [Blackfrost chat endpoint](https://blackfrostai.com/api/quickstart)
with `DeepSeek-V4.1-Flash-1214-Derisked` for each separate text request.
All six roles use the same model. A separate context for the closing
opinion provides no evidence of a different underlying model or person.
Reports and ordinary questions work without a provider or network.

The preview shows the requested response format and the token limit.
The host requests a short JSON object and sets reasoning effort to
`none` so more of the 512-token allowance is available for the answer.
These settings describe the request. They cannot guarantee a complete or
correct reply. The host still checks the model, fields and text before
displaying an opinion.

1. Confirm the project, revision, snapshot and source on the Mac. Only
   fictional summaries with known case counts are eligible. Verify the
   contents yourself before granting permission. Use nonsensitive samples.
2. Review the proposed recipients, common facts, fixed role questions and
   allowance. The numeric revision and snapshot labels appear in the shared
   summary. Your typed question, project and review aliases, private IDs,
   imported opinions, credentials and report file stay out of the model input.
3. To withhold a proposed role, type `decline Session` or another listed
   name. Withholding a specialist also holds the closing reader. The offer
   changes. To proceed, type `share` followed by the current short code.
   The offer expires after three minutes. Its code is valid once for
   the displayed version and audience. Changing the review cancels it.
   No new role starts after expiry, even within a confirmed round.
4. Watch progress or use `readings`. Try `readings Tenancy` to view one
   answer, `readings 1` to open the first round on that source, and
   `show source` to compare the local report. The client checks the model
   field returned by the API. It cannot attest to the backend.
5. Type `stop readers` to cancel the outstanding request and retain
   completed work. `withdraw` also hides earlier readings for this exact
   source, including aliases. Local audit and reading files remain private
   on the Mac. Neither command can recall data already sent. Check the
   provider’s terms before sharing.

An interrupted request remains unresolved after restart. A refusal,
malformed answer, timeout or unavailable provider stops further dispatch.
If the provider reports a length limit, that role stays failed. Its
reported usage can still count toward cost. Reaching 512 tokens alone
does not prove why an answer failed. In `readings Session`, for example,
check the status and reported usage separately. A role that never started
has no reported token count.
There is no automatic retry. A new round needs a new decision. The formal
case counts and controls come from ScorchKit. The app compares the reader’s
three structured claims with that report. Review free text yourself.

### Limits and account setup

Use the [staged Keychain check](reader-install.md#prepare-an-update)
before using a prepared account. The OMP child never receives the key.
From an enrolled folder with the review closed, `omp limit 0` disables
requests for that project. `omp limit 6` permits up to six attempts per UTC
day. The initial and maximum allowance is 12. The host checks the entire
offer fits first and counts an attempt before each send, even if the
response is lost. A project keeps up to 96 rounds. A full or unreadable
history stops new readings and leaves the original report accessible.

The app budgets USD 0.003 per request and limits each output to 512 tokens.
This local allowance cannot enforce the provider’s invoice. Estimates use
the [Blackfrost rates](https://blackfrostai.com/pricing) checked on 20
December 2026 UTC. Per million tokens, input was USD 0.40, cached input
USD 0.04 and output USD 1.50 including reasoning. Missing usage stays
unknown. A provider statement is required to establish actual charges.

### Reopen earlier readings

Type `readings` to see the original model and reported token counts.
Earlier `DeepSeek-V4.1-Flash` attempts count toward the allowance on the
UTC day they ran. Their cost estimate stays unknown because historical
rates may differ. If a stored model is unrecognized, the reader blocks
new requests and keeps the local report available. Preserve the original
history. A new preview always shows the model selected for that request.

## Work with your records

Use `omp enroll LABEL` in a trusted directory to register that exact location
and create a private project containing the examples. Use an alias of at most
32 ASCII letters, digits, hyphens or underscores. Choose nonsensitive names
for the project and reviews because the local terminal shows all labels.
The installation saves the original bytes and supplied pins under its private
`projects/` directory, outside the checkout. Folder moves and copies
require separate enrollment. A checked-out file cannot enroll a location.
The prompts below assume a verified build is on your path.

```sh
omp --check
omp status
omp select B
omp import EXTRA --fixture < fictional-review.json
```

For an authorized real import, replace `--fixture` with `--expect-plan PLAN`
and `--implementation READER_SHA256`. Use independently verified values for
the exact [status document and reader](review-status.md#establish-identity-privately).
Supply the required issuer, revocations and accepted snapshot reference as
applicable. A digest printed by an unknown build cannot establish trust.
Revisit the reference and revocations before relying on the result.
Treat old imports as historical. A new snapshot or trust decision needs a
new label. Names are case insensitive. The three sample names and their
aliases are reserved. Projects retain up to 128 labeled records.

Close the other session before changing the same project. If the selected
file is missing, use `omp select A` to recover a known sample. Restore any
missing original from a trusted backup. Never insert different bytes under
an existing identity. Report contents, including counts, can be sensitive.
Keep the local screen private.

## Build and exercise the component as a maintainer

Use the Mac toolchain, a private scratch directory on an executable volume,
and the [pinned OMP runtime](omp.md#install-in-a-private-directory).
The Python publisher step builds the Swift host. The operator runs native
executables. The Rust entry point exposes only `role-inventory` and `review-status`.

```sh
umask 077
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/private/tmp/scorchkit-target-$(id -u)}"
cargo build --release --locked --example scorchkit-reader
work=$(mktemp -d /private/tmp/reader.XXXXXXXX)
python3 -I integrations/reader/build.py --output "$work/app" \
  --reader "$CARGO_TARGET_DIR/release/examples/scorchkit-reader" --omp "$OMP_BIN"
```

The last line printed is the release directory. Use its `omp` executable in
a disposable project for testing. On macOS arm64, gate 23 builds an additional
debug copy and tests the public CLI and interactive terminal. It checks the
two examples, an independently calculated one-case variant, unavailable data,
paging, restart, a second project, mismatched state and a changed role file.
See the [security boundary](../../SECURITY.md#saved-review-application-on-apple-silicon).
