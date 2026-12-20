# Ask OMP about a saved review

This Apple silicon component opens one saved ScorchKit report in OMP 19.8.4.
It answers common questions locally using a verified reader. The first build
is for qualification. A local build alone does not complete installation,
activate a model or establish a public release.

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
