# Install ScorchKit Project 1.2

For online setup, see the [one-command installer](distribution/START.md).
The [release guide](distribution/README.md) covers signing, verification
and publishing. The instructions below cover offline installation.

Use **one archive** on a Mac or Linux computer with a local Docker engine.
The installer selects Linux ARM64 or AMD64 using Docker's server architecture.
Each payload includes the prebuilt Rust service, PostgreSQL 16 and a separate
Rust compiler for custom reports. They load from local archives as needed.
The same installation serves all your projects.

## 1. Prepare the host

- Start [Docker with Compose](https://docs.docker.com/compose/install/).
  Use a local Unix socket and the containerd image store. The release was
  exercised with Docker 29.10 and the Compose plugin. A remote Docker
  context or Windows container engine will not work.
- Provide Python 3.9 or newer at `/usr/bin/python3`. On macOS, install
  Command Line Tools if needed. On Linux install the system Python package.
- Install [native OMP](https://github.com/can1357/oh-my-pi#install)
  for your host and [tmux](https://github.com/tmux/tmux/wiki/Installing).
  OMP 19.8.4 is the tested version. The kit does not replace either command.
- Keep several gigabytes free for the release, selected payload and Docker
  layers. Keep the extracted directory private. You need no ScorchKit
  source checkout, local Rust compiler or separate database server.

Check the prerequisites in a new terminal.

```sh
/usr/bin/python3 --version
docker version --format '{{.Server.Os}}/{{.Server.Arch}}'
docker compose version
omp --version
tmux -V
```

## 2. Verify and install once

Already using a kit? Read **Upgrade and rollback** before installing
or changing your PATH.

In the directory containing the release, compare the printed digest with
the value supplied by your trusted distributor through a separate channel.
Stop on a mismatch. The accompanying checksum file is convenient for a
repeat check. It cannot establish who provided the package.

```sh
shasum -a 256 scorchkit-project-1.2.0.tar.gz
```

Linux users can substitute `sha256sum` for `shasum -a 256`. Use a fresh
extraction directory and run as your own user.

```sh
umask 077
mkdir scorchkit-install
tar -xzf scorchkit-project-1.2.0.tar.gz -C scorchkit-install
cd scorchkit-install/scorchkit-project-1.2.0
shasum -a 256 -c SHA256SUMS
/usr/bin/python3 -I install.py
export PATH="$HOME/.local/bin:$PATH"
scorchkit-project --version
```

The installer verifies the selected files and keeps a versioned copy in
`~/.local/share/scorchkit-project/releases/`. The command lives in
`~/.local/bin/`. Add the export line once to your shell profile if needed.
You can remove the extracted copy after installation. Keep the original
archive and digest for recovery. Repeating the same installation is safe.
If the installer reports **staged**, follow the upgrade section below.

## 3. Start a project

Keep your existing OMP account or run `omp setup` outside a project.
Choose a model that supports tool calls to delegate. For agent-written
reports, it also needs editing tools. Use `/model` in OMP to switch.

```sh
cd "$HOME"
scorchkit-project init my-project
cd my-project
scorchkit-project up
scorchkit-project doctor
omp
```

Ask “Which project is this, what can we review here and where did we
leave off?” A new project should report an empty history. A project can
send its name, cached count, citation and revision metadata to your
model. Review extensions before opening a project. Choose your provider
before sharing private data. The setup skill in
`.agents/skills/scorchkit-model-setup/SKILL.md` includes an optional
Blackfrost example. The kit contains no provider account or key.

Quit OMP and try the two-component example from the same folder.

```sh
scorchkit-project observe --format cyclone_dx modules/custom/example-report/fixtures/inventory.json
scorchkit-project test-report example-report
scorchkit-project report example-report
omp --continue
```

The report should show two entries. Its export includes the inventory
citation. Report builds use the frozen SDK offline. A model request
can still need network access, sign-in or another Keychain approval.

For everyday use, return to this folder and run `omp`. Use
`tmux new -s review` first for a detachable terminal. Detach with
Ctrl-B then D and return with `tmux attach -t review`.
Use `scorchkit-project down` to stop the services and retain the volume.
Run `scorchkit-project up` to resume. Use `scorchkit-project init`
with a new name for the next project. No reinstall is needed.

## Upgrade and rollback

First record `command -v scorchkit-project`, its resolved path and
`scorchkit-project --version`. Keep the entire old kit, including the
images next to its executable. Older kits may be anywhere on PATH.
Releases 1.0 and 1.1 support ARM64 only. Keep the same architecture
for each project. Never roll back an AMD64 project to those releases.

Before switching versions, back up every project, including its original
files, custom modules, identity, notes and local preferences. Run
`scorchkit-project backup .local/before-1.2.json` in each running
project with observations and retain the digest separately. Stop each
project with the current kit. Empty projects have no snapshot to export.

Run the verified installer from the new extracted directory. For a
project using emulation, include the same `--platform linux/arm64` or
`--platform linux/amd64` on **both** installer commands.

- If the installer reports **staged**, keep the previous path it prints.
  Activate the new command with `/usr/bin/python3 -I install.py --activate`.
- A first managed install activates immediately, even if another command
  exists elsewhere on PATH. If a confirmed legacy command occupies
  `~/.local/bin/scorchkit-project`, preserve it and its kit in a separate
  directory before retrying. Leave unrelated executables alone.

Put `$HOME/.local/bin` first on PATH and confirm `command -v scorchkit-project`
and `scorchkit-project --version` show the new command and version.
Then in each stopped project run

```sh
scorchkit-project upgrade
scorchkit-project up
scorchkit-project doctor
scorchkit-project history
```

Compare the project identity and records with the backup. Stop if the
managed files have edits. Keep older releases for other projects that
still need the previous command. You can always invoke a retained
executable by its full path.

To roll a project back, use the current kit's `down`, then the **previous**
executable's `rollback` and `up` from that project folder. Use its
`history` to verify the records. Use the earlier installer with
`--activate` if that version includes one. For 1.0 and 1.1, keep invoking
the previous executable by its saved path. Never delete a records
volume or replace the private identity to fix a version mismatch.

## Troubleshooting

- **No matching payload** means you need the full archive or a release
  for the server architecture. A machine configured for Docker emulation
  can explicitly select `--platform linux/amd64` or `--platform linux/arm64`.
  Use the default for native operation. Do not change architecture on an
  existing project's database volume.
- **Docker is unavailable** means you should check that the daemon is
  running and that `docker context show` points to the correct local socket.
  Ensure Compose is installed as a Docker plugin.
- **A command is already present** means the installer preserved it.
  Inspect `command -v scorchkit-project` and resolve the conflict before
  retrying.
- **Checksum mismatch** during extraction or first install means you
  need a fresh verified archive. If a repeat install detects damaged
  installed files, preserve that version's directory outside `releases/`.
  Move its command symlink aside only if it points at that exact directory.
  Reinstall from the verified archive and check the version and project
  history. Keep all project folders and Docker volumes intact.
- **OMP cannot delegate** means you should check the selected provider's
  tool support and `omp render-system --tool task` from the project.
  Account setup is independent of the containers.

## Project layout

The generated project contains the following files.

```text
AGENTS.md                  manager instructions
.omp/                      project hooks and six roles
.agents/skills/            provider setup, review and module workflows
compose.yaml               private engine and PostgreSQL services
.scorchkit/                managed metadata, migrations and Rust report SDK
scorchkit.lock             release, image identities and managed digests
scorchkit.toml  config/    your project and preferences
docs/                      operator and module guides
modules/custom/            editable Rust source, fixtures and expected output
workspace/                 plans, handoff, notes and decisions
reports/exports/           generated commentary and citations
.local/                    private state created at first start
```

This release handles supplied Cargo, npm, CycloneDX and SPDX inventories.
It retains observation metadata and supports pure text reports. It does
not ship the core checkout or require a host Rust toolchain. Keep original
inputs, prior review records and provider configuration separately.
To compare an existing VM result, use the identical local input and
`observe` with its recorded source and build revisions. Compare SHA-256,
count and citation before relying on the new project. Preserve the VM and
its original evidence. See `docs/troubleshooting.md` for snapshot recovery
and `docs/configuration.md` for compatible upgrades and rollback.

## Maintainers

From a trusted checkout with Docker BuildKit, build both payloads with

```sh
python3 -IB integrations/project/package.py /absolute/private/path/scorchkit-project-1.2.0
```

The Docker builder needs native or emulated support for both target
architectures. For a single-platform release, add `--arch arm64` or
`--arch amd64`. Only maintainers fetch pinned base images and build
Rust. The output directory has a sibling tarball and SHA-256 file.
Deliver the tarball through a trusted channel and communicate its digest
independently. Never distribute a working project or user profile.

Set `OMP_BIN` to the absolute native OMP executable. Test the extracted
release with the public installer in a disposable home.

```sh
python3 -B integrations/project/tests/distribution.py /absolute/path/to/extracted-release --full
```

The full scenario uses two loopback providers, all six roles, isolated
projects, report builds, backup and restore, rollback and restart.
Use `--arch amd64` or `--arch arm64` to exercise an explicitly selected
payload on a Docker host supporting it. Test live accounts separately
with permission and fictional data.
