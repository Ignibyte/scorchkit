# Publishing the ScorchKit inventory project

The [user guide](START.md) ships with the distribution. The launcher
and signed releases live in
[Ignibyte/scorchkit-distribution](https://github.com/Ignibyte/scorchkit-distribution).
Core remains public. Installation uses only distribution files and standard
host prerequisites. Report builds do not check out any source.

## Trust and ownership

The first invocation trusts GitHub, the distribution repository owner,
Git, npm and the host. Keep the distribution account and repository
protected. A signature does not protect a user who runs a substituted
bootstrap with a different trust key. For independent enrollment, obtain
the public key fingerprint and launcher SHA-256 directly from the publisher,
compare them against `publisher.pem` and `create.py`, then use the
verified Python launcher. Preserve that trust anchor for updates.

The launcher uses a pinned public P-256 key with OpenSSL and SHA-256.
It verifies the signed catalog before reading an executable or choosing an
image. The signed payload names the exact version, distribution, source
commit, platform, build profile, command digests, OCI manifests, indexes,
offline archive and SPDX inventories. An older installed version can be
selected for an existing project only through its matching lock or an
explicit rollback. A first installation still trusts the current channel
for freshness. Do not reuse release versions.

Keep the private signing key on the publisher's trusted machine, separate
from both repositories. Use a private backup. No signing material goes into
Docker or CI. The distribution includes the public verification key.
A key change requires independent user verification and an explicit
launcher migration. Do not replace a key through the channel it authenticates.

## Prepare the release

Use a verified offline kit from the [project packaging guide](../README.md).
Keep the build revision, approved digest, both platform images and test
evidence. Use Python 3.9 or newer, OpenSSL, Git, GitHub CLI and Syft 1.50.0.
Use crane 0.22.1 for registry readback. Verify upstream tool digests before use.
The publishing machine needs write access to the distribution repo, including
workflow files. The image workflow uses that repository's own Actions token.

Run these commands from the directory containing this document. Choose a
fresh private directory on a physical filesystem for each candidate.
Provision a signing key once for a new publisher. Retain the same key for
future versions. On a new publisher only, create it once and back it up
privately. Skip this block if the directory exists.

```sh
umask 077
publisher="$HOME/.local/share/scorchkit-publisher"
mkdir -p "$HOME/.local/share"
mkdir "$publisher" && mkdir "$publisher/candidates" &&
  openssl ecparam -name prime256v1 -genkey -noout -out "$publisher/signing.pem" &&
  openssl ec -in "$publisher/signing.pem" -pubout -out "$publisher/publisher.pem"
```

```sh
umask 077
publisher="$HOME/.local/share/scorchkit-publisher"
version=1.2.0
archive="$HOME/Projects/ScorchKit-Releases/$version/scorchkit-project-$version.tar.gz"
candidate="$publisher/candidates/$version"
revision=df9652cc217cd35ec84dc91b94f65b4379d0a5a8
digest=56a55a018020417fbbb74fd0b06d00e08442903860cafc0f0f7e406f1707d7d6
python3 -B assemble.py "$archive" "$candidate" --version "$version" \
  --revision "$revision" --sha256 "$digest" --key "$publisher/signing.pem"
python3 -B publish.py verify "$candidate" --public-key "$publisher/publisher.pem"
```

The example digest is specific to the original verified archive. New builds
need their own approved inputs. The candidate contains a clean Git tree in
`site`, release downloads in `assets` and local OCI layouts in `images`.
Only the explicit allowlist may be published. Verify the source revision
and inspect the public tree and inventory files. No generic scanner,
operator profile or working project belongs in the release.
Assembly compares the installer, embedded commands and templates against
the exact Git revision and records hashes of the build inputs. Linking the
compiled runtime to that revision remains a maintainer attestation.

## Rehearse in isolation

Use a separate Docker engine with both Linux platforms available. Run a
disposable registry bound to `127.0.0.1:54692` on that engine and accessible
from the publishing machine. Use a fresh test signing key in a private
temporary directory. Never give integration tests the publisher key.

```sh
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
export OMP_BIN="$(command -v omp)"
openssl ecparam -name prime256v1 -genkey -noout -out "$work/test.pem"
openssl ec -in "$work/test.pem" -pubout -out "$work/test-public.pem"
python3 -B assemble.py "$archive" "$work/lab" --lab --version "$version" \
  --revision "$revision" --sha256 "$digest" --key "$work/test.pem"
python3 -B publish.py verify "$work/lab" --lab --public-key "$work/test-public.pem"
python3 -B "$work/lab/site/registry.py" "$work/lab/assets" --publish
python3 -B ../tests/channel.py "$work/lab/site" --test-key "$work/test.pem" --arch arm64
python3 -B ../tests/channel.py "$work/lab/site" --test-key "$work/test.pem" --arch amd64
```

Set `work` and `OMP_BIN` to the absolute test directory and native OMP
binary. The tests exercise an empty home, real Docker, npx, native OMP
in tmux, a loopback provider, retained records and a separately signed
future-version fixture. Test the published command on a fresh unauthenticated
host before announcing it. Do not use customer data for acceptance.

## Stage and promote

Require an approved release and immutable releases enabled on the
distribution repository. Match the validation receipt before promoting,
then rerun the delivery gate after ticket archival. Keep core unchanged.
Use a new distribution tag for each version. Run only the authorized step.

```sh
python3 -B publish.py stage "$candidate" --public-key "$publisher/publisher.pem"
python3 -B publish.py readback "$candidate" --public-key "$publisher/publisher.pem"
python3 -B publish.py promote "$candidate" --public-key "$publisher/publisher.pem" --images registry
gh release verify "v$version" --repo Ignibyte/scorchkit-distribution
```

Staging uploads the distribution Git tree under a public version tag,
creates a draft, uploads the assets and reads them back. Draft status
does not hide the Git tag. Repeating a stopped stage checks the tag and
adds only missing files. Never overwrite mismatched files. Promotion
revalidates the uploaded files, publishes an immutable release, advances
`main` with a fast-forward push and starts the image workflow. Use
`--images downloads` in place of `--images registry` to serve signed
archives without dispatching the registry workflow. Confirm
the workflow result. Set visibility of each new container package to
public for anonymous access only when authorized. Check each anonymous
index and both platforms with `python3 -B "$candidate/site/registry.py"
"$candidate/assets"` using a clean Docker profile.

Check the [organization's package creation policy](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)
before planning public image delivery. A private package can be linked to
a public repository. A successful workflow verifies the publisher's view.
Test an anonymous pull separately. Enabling public package creation affects
other members of the organization and requires separate authorization.
Keep the GitHub release downloads available even when the registry works.

The signed file inventory describes the immutable tag. The default branch
can carry newer setup instructions. Compare the bootstrap, catalog and
platform commands to the tag after a documentation update. Test the
actual GitHub command on a clean machine with npm 11 and 12. npm 12
requires the per-command Git opt-in shown in the user guide. The
loopback trial uses a local directory package and cannot establish
whether GitHub installation works.

After publication, compare the GitHub release attestation with your
signed catalog. The first subject identifies the immutable Git commit.
Each release download must have the corresponding SHA-256, including
the signed catalog itself. Keep the publication record alongside the
private candidate. The `1.2.0` publisher key file `publisher.pem` has
SHA-256 `a7a81c82ad2ff51793bc930f303363bd75770df658cdfeb67ad3d4da3cb29b24`.

A failed registry pull can use the signed individual image archive on
GitHub Releases. An existing conflicting image, damaged downloaded bytes
or a bad signature stops the operation. Preserve the failed candidate for
review. Use a new version to correct a published release. For a local
project rollback, use the signed release already installed on that host
and verify history against the independent backup.
