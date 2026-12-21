# Install the saved-review candidate on Apple silicon

If the live inventory profile is active, [restore the previous command links](omp-inventory.md#roll-back-or-update)
before using this installer. Reactivate the inventory profile after servicing
the signed reader. Reselect [native OMP](omp-inventory.md#select-native-omp-on-a-prepared-mac)
for project work after reactivation.

This local qualification build is for macOS 15 or later with zsh. A publisher
supplies the package, the installer SHA-256 and an Ed25519 public key over
a separate trusted channel. The signature covers the exact build, both
licenses, local help, the OMP 19.8.4 runtime, six role instructions, reader,
interface and samples. The qualification signature does not identify an
Apple Developer ID or establish notarization. No public product release is
implied. Respect Gatekeeper and your organization’s installation policy.

## Use a verified package

Keep the extracted folder private and unchanged. In that folder, compare
the following output with the independent installer digest **before**
executing the file. Stop on a mismatch. Keep the complete folder and the
verification key for removal or recovery.

```sh
shasum -a 256 Install
```

Read the public key from your trusted receipt. A key copied from an
unverified bundle does not establish who published it.

```sh
read -r PUBLIC_KEY
./Install verify --trust "$PUBLIC_KEY"
./Install install --trust "$PUBLIC_KEY"
```

Open a new zsh terminal and try `omp sample`. In your own trusted directory,
run `omp enroll LABEL` once. From then on type `omp` there. Ask “What am I
reviewing?” or “Switch to the empty review” and follow the
[review walkthrough](reader.md). No compiler, checkout, database, VM or
model account is needed to read the samples.

## Keep an existing chat command

The installer refuses to overwrite an unrelated `scorchkit` and requires a
separately verified SHA-256 to adopt a private native Apple silicon
`~/.local/bin/omp`. Check where `whence -p omp` resolves and establish trust in
that executable first. For an approved, compatible launcher use the install
command with `--adopt PREVIOUS_SHA256`. This preserves the original executable
for bare `omp` outside enrolled locations. The original program’s network
access and permissions apply there. Existing OMP settings stay
where they are. Managed review options, including `omp --help` and
`omp --check`, belong to the reader.

All commands use `~/.local/bin`. If that folder is absent from PATH on a
fresh zsh account, installation can create a minimal `~/.zshrc`. An existing
startup file is never overwritten. An incompatible shell, another earlier
command or a conflicting file stops setup. Close open reviews before updates.

## Prepare an update

`./Install prepare --trust "$PUBLIC_KEY"` verifies and stages the release,
then prints its private directory. Preparation leaves the active commands
alone. The same install command activates the complete version. Repeat
preparation to recover an interrupted copy or first registration. An upgrade switches both
commands by changing one pointer. Reuse the exact same package when
reinstalling an existing version.

The staged `omp --check` verifies assets locally. A prepared account can use
the staged `omp --configure-reader` to provision a Blackfrost credential
through protected standard input. Never put a secret into an argument,
shell history, a project or a package. The host refuses interactive entry
and conflicting credentials. The staged `omp --reader-check` verifies
Keychain access without a request. Use `--require-reader` last on the install
command to withhold activation if this check fails. Each release uses a
separate Keychain entry. Removal preserves credentials. Changing the
credential or erasing it is a separate operator decision. A positive check
does not establish a response. Use the [fictional reading walkthrough](reader.md#ask-a-live-reader)
for the separate, optional live check.

## Restore or remove

Use the independently checked installer and its verification key.

```sh
./Install rollback --trust "$PUBLIC_KEY"
./Install uninstall --trust "$PUBLIC_KEY"
```

Rollback verifies the prior release again. Uninstall checks managed files
and links, restores the adopted command and removes a startup file only
when it still matches what the installer created. A changed profile or
command stops removal. The installer preserves modified version folders
for inspection. Repeat `uninstall` if removal is interrupted.
The private `~/.local/share/scorchkit-reader` directory retains
projects, decisions, reports, diagnostics and the sample location.
Reinstalling into that account reopens records at enrolled locations.
A real record pinned to a different reader may require the prior version
or a newly authorized import.

## When a change needs a build

| Change | Publisher work | Operator action |
|---|---|---|
| Project or saved report | None | Enroll a location or import an authorized record. |
| Built-in Rust code or a new protocol | Build the matching native release. | Install the complete update. |
| Compatible WebAssembly module | The module publisher builds and signs its artifact. | Use the engine’s separate installation and approval procedure. |
| Existing processor or host callback | Existing settings need no compilation. A compiled helper is built separately. | Use an approved helper and compatible contract in the full engine. |
| A new engine hook phase or callback contract | Update and qualify the engine or host as appropriate. | Upgrade the matching application. |
| Pinned reviewer instructions | Rebuild the inventory and matching assignments. | Install the entire verified set. |

The packaged `scorchkit` executable only supports `review-status` and
`role-inventory`. Modules, host callbacks and processors do not execute in
this reader. An optional VM would need its own build and qualification.

## Publisher rehearsal

Use a clean checkout, Node.js 24, Python 3.9 or later, the Swift toolchain,
the pinned Rust compiler, and local copies of the [official OMP release](https://github.com/can1357/oh-my-pi/releases/tag/v19.8.4)
and its [license](https://github.com/can1357/oh-my-pi/blob/v19.8.4/LICENSE).
The builder checks the runtime and license digests. It creates a new
signing key in memory for one candidate and prints the public verification
material. Preserve the original candidate. A rebuild has a new signature.

```sh
umask 077
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/private/tmp/scorchkit-target-$(id -u)}"
cargo build --release --locked --example scorchkit-reader
out=$(mktemp -d /private/tmp/candidate.XXXXXXXX)
python3 -I integrations/reader/package.py --output "$out/package" \
  --reader "$CARGO_TARGET_DIR/release/examples/scorchkit-reader" \
  --omp "$OMP_BIN" --notice "$OMP_LICENSE" --source "$(git rev-parse HEAD)"
```

The source revision is a publisher assertion. Verify checkout cleanliness,
source identity and build inputs independently. Gate 23 exercises disposable
builds with three distinct test revision labels. Test signatures do not stand
for a shipped release.
