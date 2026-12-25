# Development guide

ScorchKit is an agent-neutral security execution engine. Product changes preserve a strict split:
the engine owns authorization, effects, findings, and evidence; hosts provide planning
and interpretation around those controls.

Read `CONSTITUTION.md`, `AGENTS.md`, `SECURITY.md`, and `docs/planning/ROADMAP.md` before changing code
or scan behavior.

## Use the repository pipeline

All implementation work follows one versioned workflow:

```text
create → plan → design → implement → inspect → validate → complete → delivery
```

Start by checking the current state:

```bash
bash bin/pipeline.sh doctor
bash bin/pipeline.sh status
```

Resume the active ticket when one exists. Do not create a second active spec and notes pair. Use
`bash bin/pipeline.sh` for transitions instead of editing phase state or moving artifacts manually.

Plan and design use observable EARS requirements. Inspect records correctness, security, data
integrity, and simplification findings with a disposition. Validate requires a green
`just validate`.

A host can use `.agents/skills/scorchkit-pipeline` as an adapter to this workflow. Other agents and humans
use the same scripts and repository state.

## Match the CI tool versions

Product builds use the compiler in `rust-toolchain.toml`. The dependency and
fast jobs build cargo-machete 0.10.1 separately with Rust 1.100.0. The
[CI setup script](../../bin/ci-tools.sh) checks both versions. Running the
installed dependency checker does not change the compiler used by Cargo.

The two Ubuntu x86-64 jobs that check for secrets use the same
[Gitleaks 8.30.1 release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1).
CI checks the archive SHA-256 before extraction and the version before installation.
Keep the release and checksum together when updating the tool.

The fast and delivery gates both require the [local console](../architecture/rustal-console.md).
[Prepare the pinned dependency](../../apps/scorchkit-console/README.md#prepare-the-console-dependency)
in `target/console-source` and run `bash bin/console.sh preflight`.
The check uses a real checkout inside ScorchKit. It requires no symlinks
or changes in the parent directory.
A public checkout alone cannot satisfy this prerequisite. Keep private
source and credentials out of pull request jobs. A failed preflight blocks
the gate even when the workspace tests passed.

## Coverage files and local state

Run one coverage job per checkout. An isolated child can start without
`LLVM_PROFILE_FILE` and leave a default raw LLVM profile in the workspace.
After the report finishes, [the integration script](../../bin/integration.sh)
moves new default profiles to a private directory under Cargo's selected
target directory. It leaves existing paths and symlinks alone and preserves
the coverage result. See [local files](local-files.md) before removing build
products or archived reports.

## Database checks

Test and coverage jobs use PostgreSQL 16 for both the service and the client
utilities. Check `pg_dump --version`, `pg_restore --version` and `psql --version`
before a local upgrade rehearsal. A newer client can include restore settings
that the older server rejects. Keep the failed-rehearsal marker, snapshot
digest and separate restore checks intact.

## Run checks in the ScorchKit Linux VM

On the development Mac, the `scorchkit` Lima guest has its own source checkout and PostgreSQL
database. Start the guest with `limactl start scorchkit`. The guest's `scorchkit-build` wrapper
enters the checkout as an unprivileged account with offline Cargo and a loopback-only firewall.
Copy source changes to the guest before testing. The guest has no shared Mac folders or SSH agent.

```sh
limactl shell --workdir=/ scorchkit -- scorchkit-build just integration
limactl shell --workdir=/ scorchkit -- scorchkit-validate
```

The validation launcher runs `just validate` in the guest checkout.
The guest provisioning account fetches the official RustSec database and the registry entries
for both lockfiles. The build account verifies the archive checksums and serves the snapshot
on loopback for the duration of the check. The launcher prints the upstream revisions used.

The configured guest has Node.js, Chromium and a matching ChromeDriver. The wrapper starts a
login session for the build account so Chromium can run under Snap confinement. The VM uses one Cargo build job during delivery checks. Stop the VM with `limactl stop scorchkit`
to keep its checkout and data.

## Source layout

See [workspace boundaries](../architecture/workspace.md) for dependencies and ownership.

```text
crates/
  scorchkit-time/      shared UTC timestamps and v1 encoding
  scorchkit-control/   versioned control API contracts
  scorchkit-extension/ portable guest protocol and host contracts
  scorchkit-policy/    engagement and scope contracts
  scorchkit-core/      findings, evidence, targets, results, and events
  scorchkit-config/    configuration and credential contracts
  scorchkit-executor/  bounded scheduler and durable job contracts
  scorchkit-tools/     bounded subprocess ownership
  scorchkit-{web,code,infra,cloud}/  family descriptors and categories
  scorchkit-storage/   persistence record models
  scorchkit-mcp/       MCP schemas and tool contracts
  scorchkit-cli/       CLI argument contracts
  scorchkit-agent/     host manifest and typed reasoning contracts
src/
  engine/       policy-sealed contexts plus compatibility re-exports
  facade.rs     public construction and authorization boundary
  recon/        native DAST reconnaissance modules
  scanner/      native DAST vulnerability modules
  tools/        DAST external-tool adapters
  sast/         native code analysis
  sast_tools/   SAST external-tool adapters
  infra/        TCP, TLS, DNS, nmap, and CVE correlation
  cloud/        bounded cloud adapters and quarantined provider code
  runner/       family orchestration, job service, and compatibility re-exports
  cli/          command execution and terminal presentation
  mcp/          local stdio transport and tool business logic
  storage/      PostgreSQL adapters and migrations
  report/       terminal, JSON, HTML, SARIF, and PDF output
  agent/        local autonomous adapter
  ai/           provider process adapters and reasoning workflows
```

The root `scorchkit` package remains the public library and binary. Compatibility modules preserve
existing import paths while the extracted package owns the underlying type or implementation. Read
[the workspace boundary](../architecture/workspace.md) before adding an internal dependency.

## Preserve the effect boundary

Every public path that can create network, filesystem, cloud, credential, or subprocess effects
requires an `Engagement` decision for the canonical target, capability, and effect class before the
resource is created.

- Build production contexts through `facade::Engine`.
- Use `ScanContext::http_client()` for target HTTP.
- Use context-owned tool execution for external programs.
- Keep code traversal under the canonical authorized `CodeContext::path`.
- Use `PolicyNetwork` for native DNS, TCP, and TLS inside the crate.
- Authorize provider endpoints and cache paths separately from scan targets.
- Keep native cloud SDK modules out of production until their authentication and service transports
  enforce the same boundary.

Prompts, project registration, config target lists, and agent approval are context. They do not grant
effects. See `SECURITY.md` for the enforced support boundary.

## Add or change a module

Choose the family whose context owns the required effect. Add the implementation to its registry and
update `tests/module_census.rs` when the production count changes. Trusted out-of-tree DAST and SAST
examples live under `examples/custom_scanner` and `examples/custom_code_scanner`.

The detailed contracts are in:

- [module architecture](../architecture/modules.md);
- [Rust module extension API](../plugin-sdk.md);
- [custom module tutorial](../tutorials/06-extending-with-custom-modules.md);
- [CVE backend tutorial](../tutorials/07-extending-cve-backends.md).

For an external program, define one bounded invocation and parse its output separately. Do not call
`std::process`, `tokio::process`, or a raw runner from a module. The shared executor owns executable
resolution, timeout, output caps, exit policy, process-tree cleanup, and authorization.

## Test public behavior

The CLI writes tracing events to stderr at every verbosity level. Capture
stdout and stderr separately when consuming a command result. Check the exit
status first, then parse the entire stdout document for JSON commands.
Include a case with diagnostics enabled. A slow database read can generate
a warning even when a command succeeds.

Use integration and end-to-end checks through public interfaces. The owner
retired unit and mutation testing on 2026-12-05. Exercise relevant cases from
the following list.

- pure parser and mapping fixtures;
- policy denial and authorized-control tests;
- loopback network tests with explicit scope;
- injected process execution contracts;
- profile and registry selection tests;
- report, CLI, MCP, storage, and schedule integration tests when those surfaces change.

Do not use external targets in the automated suite. A timeout against a remote address is not a
passing test. Database-backed delivery uses a migrated disposable PostgreSQL database through
`DATABASE_URL`.

Reasoned live-network smoke tests may remain ignored during normal execution. Do not add a silent
skip, retry, baseline, suppression, or broad exclusion to obtain green.

## Quality commands

On macOS arm64, delivery gate 23 requires Node 24 or newer, Python 3.9 or
later, Swift, tmux, sandbox-exec, `OMP_BIN` pointing to the
[qualified OMP binary](omp.md), and `OMP_LICENSE` pointing to its
[19.8.4 license](https://raw.githubusercontent.com/can1357/oh-my-pi/v19.8.4/LICENSE).
The gate builds the Rust reader and checks [signed installation and recovery](reader-install.md)
in disposable home directories. Both gate 23 and Mac CI run the
[inventory replay](omp-inventory.md#repeat-the-local-checks) with the pinned
OMP client and simulated guest and provider replies. This covers interrupted
reviews, reviewer failures and request limits without a VM or provider key.
The separate VM check requires the prepared guest. All platforms run the
offline repair and reopening suite.

Run `just functional` to reopen a saved investigation in two independent ScorchKit server processes.
Both servers reject a mismatched run digest. The HTTP check starts a loopback server, signs in,
opens the review and verifies that changing its goal invalidates it even with a new digest.
For each ticket, exercise the changed public interface and record what you observed in its validation notes.

Run `just integration` for the workspace integration targets, `just check` during development,
and `just validate` for delivery. The gate measures coverage using the integration targets.
The [integration script](../../bin/integration.sh) reads test names from Cargo
metadata for both commands. It uses tab separators to keep Windows line
endings out of arguments and rejects empty or malformed names. The normal suite runs
every selected test executable even if an earlier executable fails.
Any such failure still fails the command.

Git checks out repository text with LF endings on every host. This keeps workflow
contracts and the exact bytes of the packaged roles stable. On Windows the CLI
reserves 16 MiB of main-thread stack at link time so a debug build can parse
commands such as `--version`. The setting applies only to the CLI binary.

For local publication, both the catalog and the provider cache sync regular files
before replacing pointers. Unix also syncs the containing directory. Windows uses
write-through file handles and checks the publication directory for reparse points.
Those checks cannot guarantee that a rename survives a power loss. Verify recovery
from the retained files before relying on a recovered pointer.

The browser and database checks exercise the running application in the isolated guest.

## Code conventions

- Deny unsafe code and return typed errors for malformed or operator-controlled input.
- Document public items and modules.
- Keep domain, policy, findings, evidence, and execution independent of CLI, MCP, storage, and agent
  providers.
- Keep terminal output out of library execution paths. Publish structured events and render them at
  the CLI boundary.
- Preserve scanner evidence and label agent-generated analysis separately.
- Justify a narrow lint suppression next to the item. Do not add crate-wide or lint-group allows.
- Keep actionable marker comments in planning documents, not source code or guides.

## Documentation and completion

Update the architecture or guide that owns the changed public behavior. Avoid copying large source
snippets into several documents because they drift. Link to a single canonical example and make
advertised extension crates compile in isolation.

During validation, run `just validate` and check `bash bin/pipeline.sh receipt`.
After passing validation, start completion, update the changelog and durable
documentation, submit the AAR and record reusable lessons. Close the ticket
and verify the resulting worktree from the repository root.

```sh
bash bin/pipeline.sh pass complete
bash bin/pipeline.sh check
just validate
bash bin/pipeline.sh receipt
```

Archival changes the worktree. Any later content change requires a fresh
delivery receipt. Verify it again before a commit or pull request.
