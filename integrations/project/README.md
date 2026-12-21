# ScorchKit project kit

Start with a trusted ARM64 kit, a local Linux ARM64 Docker engine with
Compose v2, Python 3.9 or later at `/usr/bin/python3`, and native OMP
(tested with 19.8.4). Install tmux for detachable conversations. Configure
your chosen provider with `omp setup` first. The kit contains no provider
account. Version 1.1 ships a provider setup skill and keeps engine, compiler
and report SDK at 1.0. Use `/model` in OMP to change the selection. The
manager needs tool calling to delegate and reports require editing tools
for agent-authored source.
The first start may pull the pinned PostgreSQL image. Keep the kit in
a private folder on this machine. Compare the CLI digest with the value
supplied separately by your distributor, then verify the archive list.

```sh
cd /path/to/kit
shasum -a 256 -c SHA256SUMS
export PATH="$PWD:$PATH"
cd "$HOME"
scorchkit-project init my-project
cd my-project
scorchkit-project up
scorchkit-project doctor
omp
```

Add the kit directory to your usual PATH for future shells. Only open
projects and extensions you trust. Ask “Which project am I in, what can
we review here and where did we leave off?” See `docs/index.md` in your
new folder for the example inventory, the roles and the report workflow.
The UI displays cached local history. Refresh it with `scorchkit-project status`.
The name, count, citation and revision metadata may enter your selected
model's context. Use a suitable local provider for private material.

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

From a trusted source tree, run
`python3 -IB integrations/project/package.py /absolute/path/to/new-kit`.
This builds and exports the runtime and independent compiler. It prints
the CLI checksum. Distribute the complete kit through a trusted channel.
To rehearse with a disposable home, set `OMP_BIN` to the absolute native
OMP executable and run
`python3 -B integrations/project/tests/acceptance.py /absolute/path/to/new-kit`.
The test uses real Docker services and a local scripted inference endpoint.
It exercises all six roles with two simulated provider choices. It never signs
in to a live provider. Compatible upgrades retain custom setup instructions.
Only the unedited model preferences from 1.0 are reset.
