# Start a ScorchKit project

From the directory where you keep projects, run one command.

```sh
npx --yes --allow-git=root github:Ignibyte/scorchkit-distribution my-project
```

The command creates `my-project`, starts the local services and opens
native OMP there. Choose a new folder name. To stop after the health
check, append `--no-launch`. A first-time OMP user can configure a
provider separately with `omp setup`. Keep the account in OMP.

The command works with npm 11 and 12. The [Git option](https://docs.npmjs.com/cli/v12/using-npm/config/#allow-git)
allows the requested package for this invocation. It leaves your npm
configuration unchanged. To pin the bootstrap to this release, append
`#v1.2.0` to the repository name. The launcher still checks the signed
channel when selecting a kit.

## What to install first

Use a Mac or Linux computer with a local Docker engine, Compose plugin,
containerd image store and Linux ARM64 or AMD64 support. Install native
OMP, tmux, Git and Node with npx. The launcher uses Python 3.9 or newer
at `/usr/bin/python3`, curl and OpenSSL in `/usr/bin`. Add
`$HOME/.local/bin` to PATH for future shells. No Rust installation,
core checkout or GitHub sign-in is required. For an existing shell use

```sh
export PATH="$HOME/.local/bin:$PATH"
```

The installer sets this for the OMP it starts. Add the export to your
shell profile if needed for later sessions. If startup stops after
creating the project, keep that folder and follow the recovery command
printed by the launcher. You can resume with `scorchkit-project up`
and `scorchkit-project doctor` from the new directory.

If the public launcher is already downloaded from a trusted release,
run `/usr/bin/python3 -I create.py my-project` without Node or Git.
Trust the launcher source before running it. Its embedded public key
verifies the signed release catalog, selected CLI and image identities.
The initial installer itself is trusted through your distribution source.

The command looks up each image by digest in the GitHub container
registry. If a pull fails, the launcher verifies the corresponding
image archive from the GitHub release before loading it. It refuses
conflicting local tags. On a host configured for emulation, add
`--platform linux/amd64` or `--platform linux/arm64` on first install.
Keep that platform for the lifetime of the installation.

## Return and extend

```sh
cd my-project
scorchkit-project doctor
omp
```

Use `scorchkit-project up` first if services are stopped.
The directory contains manager instructions, six roles, local skills,
hooks, editable reports and the SDK. Read the project README before
sharing any data with an OMP provider. Review extensions as executable
code. The model can receive project and inventory summary metadata.

Try the supplied example from the project folder.

```sh
scorchkit-project observe --format cyclone_dx modules/custom/example-report/fixtures/inventory.json
scorchkit-project test-report example-report
scorchkit-project report example-report
```

The first report downloads the compiler image. Subsequent compilations
run offline. The project accepts supplied local inventories and produces
cited summaries. Keep the original inputs separately.

## Versions and recovery

`scorchkit-project update` checks for a signed release and stages it for
new projects. Existing projects keep their exact installed version.
Use `scorchkit-project init another-project` to create another folder,
then enter it and run `scorchkit-project up` and `omp`.

Before upgrading, save the entire project directory privately. In a
running project with observations, run `scorchkit-project backup .local/pre-upgrade.json`
with a fresh filename and save its digest separately. Then run

```sh
scorchkit-project down
scorchkit-project upgrade
scorchkit-project up
scorchkit-project doctor
scorchkit-project history
```

Compare the project and records with the backup. To return to the exact
version used before the upgrade, stop the project, run `scorchkit-project rollback`,
then repeat the startup and checks. Keep the host architecture and
Docker volume unchanged. Local modifications to managed files require
reconciliation. Keep your own modules, skills and notes in the project.
Keep `~/.local/share/scorchkit-project/channel` for the matching signed
commands and per-project upgrade history. A fresh project with no
recorded upgrade has no rollback target.

If you already use the **identical** offline kit, append `--adopt`
to the creation command to enable signed updates. The launcher checks
the existing link and executable and keeps the old kit. Back up your
projects first. Other commands and unmatched versions are preserved.
A damaged cached release also stops setup.
Preserve the damaged copy separately before reinstalling a verified copy.
Never discard a project identity or records volume to fix a launch error.

For disconnected use obtain the complete archive and independently
verified digest from the release publisher, follow the included offline
README and retain its versioned launcher. The online channel and offline
installer use separate installation paths. Use one per user profile.
