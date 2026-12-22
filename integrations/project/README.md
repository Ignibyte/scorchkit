# Install the ScorchKit Project 1.3 candidate

The 1.3.19 build is local and unpublished. The signed 1.2.0 kit remains
the distribution baseline. The candidate adds a [private release footprint](template/docs/reference/inputs.md#private-release-footprint).
It preserves the existing inventory format. Keep the original project,
volume and release kit for rollback. Inventory backups omit footprints.

See [session readiness](#check-session-readiness) before granting a check.

For online setup, see the [one-command installer](distribution/START.md).
The [release guide](distribution/README.md) covers signing, verification
and publishing. The instructions below cover offline installation.

Use **one archive** on a Mac or Linux computer with a local Docker engine.
This candidate requires a native Linux ARM64 Docker server. The payload
includes the pinned headless Kali worker, Rust service, PostgreSQL 16 and
a separate Rust compiler for reports. They load from local archives as needed.
The same installation can serve projects on the matching kit.

The host command is `scorchkit-project`. Since 1.3.17 the Debian service
starts `scorchkit-runtime serve` and the disposable Kali image starts
`scorchkit-worker`. The earlier image names `scorchkit` and
`scorchkit-defense` remain compatibility links inside their respective
images. The full operator CLI and standalone defense launcher are separate
host installations.

## 1. Prepare the host

- Start [Docker with Compose](https://docs.docker.com/compose/install/).
  Use a local Unix socket and the containerd image store. The release was
  exercised with Docker 29.10 and the Compose plugin. A remote Docker
  context or Windows container engine will not work.
- Provide Python 3.9 or newer at `/usr/bin/python3`. On macOS, install
  Command Line Tools if needed. On Linux install the system Python package.
- Provide the system verifier at `/usr/bin/openssl`. A disposable build
  key seals the launcher and image manifest. Only a separately trusted
  archive digest establishes the origin of this local candidate.
- For optional conversation and terminal sessions, install [native OMP](https://github.com/can1357/oh-my-pi#install)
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
/usr/bin/openssl version
```

## 2. Verify and install once

Already using a kit? Read **Upgrade and rollback** before installing
or changing your PATH.

In the directory containing the release, compare the printed digest with
the value supplied by your trusted distributor through a separate channel.
Stop on a mismatch. The accompanying checksum file is convenient for a
repeat check. It cannot establish who provided the package.

```sh
shasum -a 256 scorchkit-project-1.3.19.tar.gz
```

Linux users can substitute `sha256sum` for `shasum -a 256`. Use a fresh
extraction directory and run as your own user.

```sh
umask 077
mkdir scorchkit-install
tar -xzf scorchkit-project-1.3.19.tar.gz -C scorchkit-install
cd scorchkit-install/scorchkit-project-1.3.19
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

The offline CLI needs no model account, OMP, tmux or host Rust compiler.

```sh
cd "$HOME"
scorchkit-project create my-project --host cli
cd my-project
scorchkit-project doctor
scorchkit-project managed example
```

The last command previews a fictional release. Review the declaration
before using its five-minute `--approval` value with `managed example`.
Use a separate project for your own release. The optional `--host` choices
`codex`, `claude` and `omp` record a handoff in the response. They do
not launch or configure a client. Check the assignment and create its
private registration with `managed config` before a managed session.
Doctor separates executable presence and prior local tests from proof of
a current session. All clients require service authorization, even without
hooks. No live reviewer or trusted lifecycle hook has been qualified.

### Read the component report

Run `scorchkit-project doctor` inside a running project. The JSON keeps
`status`, `kit`, `omp`, `tmux` and `enforcement`. Since 1.3.18 it also
includes `components`. Each entry gives the executable, role, platform,
state and the checks behind that state.

| Entry | What a successful check establishes |
|---|---|
| `launcher` | The running host command checked the local seal and project lock. Its version is the kit version. |
| `runtime` | The pinned, healthy service answered a status request for this project over its private socket. The service version can differ from the kit version. |
| `database` | The healthy pinned PostgreSQL service mounts the original records volume read-write. Both services mount the same project socket volume. |
| `worker`, `builder` | The image ID and native platform match the kit. Neither job starts during this check. The builder runs the read-only `build-module` script through `sh`. |

Doctor may load a missing image from the verified offline archive.
A stopped service or mismatch causes an error without a readiness report.
Use `enforcement` to distinguish client detection, past tests and current
verification. Check your assignment and `capabilities` separately for the
selected input and explicit grants. Doctor neither grants work nor tests a
provider. Keep full output private because status can contain project data.

Use the installed `docs/agent-guide.md` for the first call and reply
expected of each role. Keep the five saved-opinion prompts separate from
managed assignments. An OMP opinion or cached summary cannot stand in for
a service receipt.

### Optional OMP conversation

Keep your existing OMP account or run `omp setup` outside a project.
Choose a model that supports tool calls to delegate. For agent-written
reports, it also needs editing tools. Use `/model` in OMP to switch.

```sh
omp
```

Ask “Which project is this, what can we review here and where did we
leave off?” A fresh project starts with an empty inventory history. A project can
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
`scorchkit-project backup .local/before-1.3.json` in each running
project with observations and retain the digest separately. Stop each
project with the current kit. Empty projects have no snapshot to export.

The export contains inventory observations only. Retain a private cold
backup of the stopped volume together with the entire project. Managed
records and authority depend on the original path, identity, keys and
volume. A fresh import restores no approvals. Run the verified installer
from the new extracted directory on the original native ARM64 server.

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
scorchkit-project preflight
scorchkit-project upgrade
scorchkit-project up
scorchkit-project doctor
scorchkit-project history
```

Preflight checks the original storage and all four pinned images.
It can load missing images from verified local archives. After an interrupted
file update, keep the private transition journal and repeat the same
operation with the same target kit. After an interrupted migration, retry
`up` with the matching kit. Retain the previous kit and storage throughout.
Compare the project identity and records with the backup. Stop if the
managed files have edits. Keep older releases for other projects that
still need the previous command. You can always invoke a retained
executable by its full path.

The 1.3.17 worker rename changed the image identity. The new service
reads completed 1.3.16 receipts with their original image IDs. It requires
the current image for new measurements. A 1.3.16 service cannot read
receipts from the new worker. Rehearse rollback **before** accepting new
measurements. After new work, keep the current kit and volume to read it.
For recovery to the earlier state use the matched pre-upgrade files and
cold backup, keeping a separate copy of any newer state.

To roll a project back, use the current kit's `down`, then the **previous**
executable's `rollback` and `up` from that project folder. Use its
`history` to verify the records. Use the earlier installer with
`--activate` if that version includes one. For 1.0 and 1.1, keep invoking
the previous executable by its saved path. Never delete a records
volume or replace the private identity to fix a version mismatch.

## Troubleshooting

- **No matching payload** means the native server is unqualified for this
  build. Preserve the previous executable and volume. Do not emulate a
  different architecture or change the project platform.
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

From a trusted checkout with Docker BuildKit, build the local candidate with

```sh
python3 -IB integrations/project/package.py /absolute/private/path/scorchkit-project-1.3.19
```

The native ARM64 builder needs the exact installed image recorded in
`runtime/src/worker.id`. No AMD64 worker has been qualified. Keep the
signed 1.2 channel separate. Only maintainers build Rust. The output directory has a sibling tarball and SHA-256 file.
Keep the candidate local and verify the independently retained digest. Never distribute a working project or user profile.

Set `OMP_BIN` to the absolute native OMP executable. Test the extracted
release with the public installer in a disposable home.

```sh
python3 -B integrations/project/tests/distribution.py /absolute/path/to/extracted-release --full
```

The full scenario uses two loopback providers, all six roles, isolated
projects, report builds, backup and restore, rollback and restart.
The optional `--arch arm64` must match the server. Live accounts require
separate permission and fictional data.

The footprint rehearsal also requires the trusted original 1.2 CLI.
Use the candidate payload for your native architecture. Both projects
and their storage are disposable.

```sh
python3 -B integrations/project/tests/footprint.py /absolute/path/to/extracted-release/linux-arm64 /absolute/path/to/1.2.0/scorchkit-project
python3 -B integrations/project/tests/kit.py /absolute/path/to/extracted-release/linux-arm64 /absolute/path/to/1.2.0/scorchkit-project
```

## Check session readiness

Use a running project with an accepted [footprint](template/docs/reference/inputs.md#private-release-footprint).
The local candidate requires the previously verified Linux ARM64 defense
image. The [inventory](../../docs/planning/intake/INTAKE-blue-capabilities.md#verified-inventory)
records its full image ID. Discovery never pulls or installs it.

From the project root, select one inventory and name each permitted operation.

```sh
scorchkit-project capabilities --input modules/custom/example-report/fixtures/inventory.json \
  --format cyclone_dx --allow inventory_scan --allow inventory_review
```

The CLI reports which operations are eligible. Its own advertised list is
empty. To start a client session, configure that same working directory,
the trusted absolute path to this kit's `scorchkit-project` and the arguments
below. Keep the configuration private.

```json
["defense-mcp", "--input", "modules/custom/example-report/fixtures/inventory.json",
 "--format", "cyclone_dx", "--allow", "inventory_scan", "--allow", "inventory_review"]
```

Initialize the stdio connection and request `tools/list`. The two tools
accept an empty object. Add both `--report .local/report.json` and
`--allow report_verify` at launch to compare a saved checker report.
The [input reference](template/docs/reference/inputs.md) describes supported formats.
With no grants, no checks are advertised. Only the operator selects files.

Read `_meta["scorchkit/capabilities"]` on the list response to see the
project, policy, revision, image, prerequisites and operations actually
advertised. `last_verified_run` begins empty. List again after a successful
call for its citation, session binding and Unix time in seconds. The session
holds the selected bytes in memory and verifies file identity by content before returning an observation. Restart after editing files or changing
grants. Worker loss, a changed release or unavailable project invalidates
discovery. Correct the reported gaps and start a fresh session.
Checks here measure local inventory metadata. A successful call cannot
approve a release. Each connection permits up to 128 messages, 32 KiB per
line, and one hour. The original 1 MiB input, 16 KiB report and 20-second
worker limits still apply.

For acceptance, use the original trusted `scorchkit-defense` and Codex
executables on PATH and the native OMP setting above. The suite creates
temporary homes and projects and runs the app server without a model turn.

```sh
python3 -B integrations/project/tests/capabilities.py /absolute/path/to/extracted-release/linux-arm64
```

## Retain worker receipts

Use the same accepted footprint and selected image as for discovery. For a
new measurement, omit the request ID or choose a fresh 32-character lowercase
hexadecimal ID. Record it before dispatch if you need to retry after a lost
connection. Use the same request ID only for the same operation and inputs.

```sh
scorchkit-project defense-run inventory_scan --allow inventory_scan \
  --input modules/custom/example-report/fixtures/inventory.json --format cyclone_dx \
  --request-id aaaa1111bbbb2222cccc3333dddd4444
scorchkit-project defense-run worker_inventory --allow worker_inventory
scorchkit-project defense-history
scorchkit-project history
```

The first call adds one application observation. The second counts installed
packages inside the worker. A matching retry returns the original receipt
with `replay` set. Use a new ID for a fresh check. An unsuccessful run exits
with status 1. Inspect `receipt.outcome` for a recorded failure. Invalid CLI
selections and an unavailable project can fail before a receipt exists.

`defense-history` returns the latest 64 attempts first. If `before` has a
value, pass it to `defense-history --before NUMBER` for the next page. The
volume holds up to 1024 attempts and 512 application observations. A null
outcome means no confirmed result. A start left unfinished for 45 seconds
is marked interrupted on the next worker request, including a history read.
Keep the private volume for recovery. The older inventory export omits this
history. A project rollback retains the tables but older clients cannot
display the receipts.

MCP uses the same four operator grants. The package operation takes no
inventory. Project tool calls now write receipts. A successful call includes
`_meta["scorchkit/receipt"]`. A repeat of the same operation and request ID
within the same session reuses that request. A changed selection requires
a new session. Use the CLI to review retained attempts across sessions.
Inventory metadata and report comparisons describe only the selected bytes.

The verified ARM64 image contains dpkg-query 1.23.12 from dpkg (GPL-2.0 or
later) and GNU timeout 9.12 from coreutils (GPL-3.0 or later). The package
query uses a fixed listing of binary name, version, architecture and status
with an eleven-second limit and one-second kill grace. The qualified
listing contains 80 installed rows in 2712 bytes. Its SHA-256 is
`45cf086d1dcd923209b479be324d95bdc1d0c18bb69c89c7b18ba6cc2691d9ad`.
Only its digest, count, image and citation are retained as evidence.
A different image or package listing requires separate qualification.

```sh
python3 -B integrations/project/tests/worker.py /absolute/path/to/extracted-release/linux-arm64
```

## Resume a release review

From a running project, run `scorchkit-project footprint show`. Copy the
project ID, accepted identity, policy and one declared component into a
private plan. The example uses the shipped inventory and a component named
`web`. Substitute the output of `shasum -a 256 modules/custom/example-report/fixtures/inventory.json`
for the inventory digest. Use short lowercase identifiers without private
paths or secrets.

```json
{
  "schema": "scorchkit.release-review/v1",
  "project": "PROJECT_ID",
  "revision": "ACCEPTED_FOOTPRINT_ID",
  "policy": "rules-1",
  "subject": "web",
  "goal": "release",
  "limit": 2,
  "seconds": 1800,
  "questions": [
    {"id":"inventory","criterion":{"kind":"inventory_count","format":"cyclone_dx","sha256":"DIGEST"}},
    {"id":"tenant","criterion":{"kind":"tenant"}},
    {"id":"session","criterion":{"kind":"session"}},
    {"id":"audit","criterion":{"kind":"audit"},"depends_on":["inventory"]}
  ]
}
```

Save it as `.local/plan.json`. Use a fresh 32-digit lowercase hex request ID
for each intentional action. The opening ID becomes the review ID. Copy
the returned review `identity` into `PARENT` before the next change.

```sh
scorchkit-project review open .local/plan.json --request-id "$REVIEW"
scorchkit-project review step --review "$REVIEW" --parent "$PARENT" --request-id "$STEP" \
  --question inventory --allow inventory_scan --format cyclone_dx \
  --input modules/custom/example-report/fixtures/inventory.json
scorchkit-project review list
scorchkit-project review show --review "$REVIEW"
```

Expect two packages and three unresolved controls. The proof covers the
selected inventory bytes. Ownership by the declared component and the
identity of any build remain unverified. A missing inventory digest keeps
its question blocked. Questions require unique criteria and IDs. Dependencies
must resolve within this review and have no cycles. A ready question requires
a separate grant before the service can reserve work.

`review pause` and `review resume` take the review ID, current parent and a new
request ID. After a lost client, use `list` and `show` to find and reconcile a
pending step. Wait for a terminal receipt or the worker recovery deadline.
Repeating the identical command with the original request ID replays that
event. A failed start that reached the worker consumes one call. After a
transient failure, use `review link` with the current parent, review,
request ID, question and `--worker` followed by the request ID of an
independently verified local inventory scan. The link must match the
same release, policy, format and bytes. The original failure stays in history.

Plans accept up to 32 questions, 16 dependencies per question, 1–32 attempts
and 1–86400 seconds. The project stores up to 128 reviews with up to 128
events each. Read `stop`, `expired`, `capacity_gap` and each question’s
`reason` together. A newer footprint supersedes the previous review. Open a
new review to change scope. Keep the original volume to retain decisions.

```sh
python3 -B integrations/project/tests/ledger.py /absolute/path/to/extracted-release/linux-arm64
```

## Enforce assignments

Start with a fresh review from the example above. Bind it before the first
step. The operator keeps the original database volume and private
`.local/operator.key`. Use a new 32-digit lowercase hex request ID for
each action. Keep the issued files outside shared folders and prompts.
A child receives only its assignment through the trusted local launcher.
The operating system account and Docker administrator have full local trust.

```sh
scorchkit-project managed start --review "$REVIEW" --parent "$PARENT" \
  --request-id "$MANAGER" --issue .local/manager.json
scorchkit-project managed show --authority .local/manager.json
```

Save this example as `.local/grant.json`. The time and attempt limits must
fit within the remaining parent allowance.

```json
{"kind":"delegate","grant":{"role":"build","question":"inventory","limit":1,"seconds":600,"check":true,"delegate":false}}
```

```sh
scorchkit-project managed act .local/grant.json --authority .local/manager.json \
  --request-id "$BUILD" --issue .local/build.json
scorchkit-project managed step --authority .local/build.json --question inventory \
  --parent "$PARENT" --request-id "$STEP" --allow inventory_scan --format cyclone_dx \
  --input modules/custom/example-report/fixtures/inventory.json
```

Use the returned citation in a private reply file and supply it to
`managed act` with the build authority and a fresh request ID.

```json
{"kind":"submit","question":"inventory","worker":"STEP_ID","citation":"RETURNED_CITATION"}
```

The managed view includes the current head, consumed allowance, reply,
outstanding requirements and evidence for the assignment. Each descendant
spends from all ancestors. Use the identical action and ID for a retry.
`pause` holds work below the caller. `resume` requires active ancestors.
Use `revoke` or `reassign` with a child assignment ID in `target`. Reassignment
also takes a fresh `--issue` file. A lost worker can take 45 seconds to
reconcile. Reopen with `managed show` and check the remaining allowance.
Keep the authority and original project volume to resume from another client.

A manager can use `{"kind":"end_with_gaps"}` when no attempt is in progress.
For successful completion, resolve every question and obtain each assigned
reply. Delegate a separate `close` role with a null question, zero calls,
and both flags false. The closer reads `assignment_status` in MCP or
`managed show` in the CLI, reviews the displayed evidence and submits
`{"kind":"attest","digest":"CLOSING_DIGEST"}` against that snapshot.
The manager then requests `{"kind":"close"}`. This completes the work.
Formal control decisions have their own evidence requirements. The example
with three missing controls can only end with gaps.

`managed config --host codex --authority .local/build.json` prints the
project-local command, arguments and directory for inspection. Verify
the executable independently. Supply the same question, grant, format and input as
the step to expose an eligible check. Choose `claude` or `omp` for another
client. Keep each registration private. For OMP, apply the returned
`omp_settings` to a private profile before starting. This keeps servers
separate and gives OMP up to seven seconds to populate the initial catalog.
A cold start with the default display wait sometimes omitted the tool
despite a connection. Verify the actual tool list after startup.

Use `managed mcp` for a direct stdio client. The same service rules apply
when all hooks are absent. A handshake records a connection. To register a
callback, add `--session-file` with the path of an owner-only file holding
the native nonzero session UUID. The optional pinned callback accepts a
bounded JSON event with matching physical
`cwd`, `hook_event_name`, `session_id` and `turn_id`. Only the normalized
event and hashed identifiers survive. A missing or conflicting callback
leaves evidence requirements in place. No automatic model turn follows.
Use `managed audit --authority .local/manager.json` for the latest 128 decisions.

The native client rehearsal used Codex 0.179.0 for status, check and reply,
Claude Code 2.1.355 for connection and OMP 19.8.4 for tool discovery.
A provider turn and trusted native stop or child hooks remain unverified.

```sh
python3 -B integrations/project/tests/managed.py /absolute/path/to/extracted-release/linux-arm64
python3 -B integrations/project/tests/managed_hosts.py /absolute/path/to/extracted-release/linux-arm64
```

## Open the manager in Codex

Try this with a new, empty fictional project. Start the kit and preview
its proposed first release.

```sh
scorchkit-project init Trial
cd Trial
scorchkit-project up
scorchkit-project managed example
```

If the preview matches your intent, put its approval in `APPROVAL` and
accept it within five minutes. The example opens one hour of review with
one count attempt. It uses only the shipped two-component inventory.

```sh
scorchkit-project managed example --approval "$APPROVAL"
scorchkit-project managed brief --authority .local/manager.json
scorchkit-project managed config --host codex --authority .local/manager.json \
  --question inventory --input modules/custom/example-report/fixtures/inventory.json \
  --format cyclone_dx --allow inventory_scan
```

Inspect the command, directory, selected file and grant privately. To install,
repeat the last command with `--install`. This writes a private
`.codex/config.toml` with an ignore rule and preserves existing edits.
It leaves account and trust decisions to you. Open the project in a trusted
Codex client. Confirm that `scorchkit_review` offers `assignment_brief`.
Only use a provider session approved for the displayed project data.

> What changed in this release? Run the approved inventory check once,
> cite the result and tell me what still needs evidence.

Ask the manager to read the brief, check the inventory, submit the matching
receipt and refresh the brief. Expect two packages. Tenant, session and
audit proof are still missing. The formal result stays open. For a real
approved footprint, use a fresh review and manager authority from
[Enforce assignments](#enforce-assignments) in place of the example.

Without a provider, use `managed step` with the same authority, question,
input, format and grant, the latest brief `head` as `--parent` and a fresh
32-digit lowercase hex `--request-id`. Follow the cited reply procedure
above. Run `managed brief` again after restarting the project. Supply the
same selection and grant to compare readiness. A changed selection calls
for a fresh session. Match the receipt ID and citation before submitting.

The service separates client connection, operator-reported reviewer state
and actual measurements. A manager can record a negative report through
`managed act` with `{"kind":"reviewer_status","entry":{"state":"unconfigured"}}`.
For `unavailable` or `declined`, include `session` and `model` in the entry,
both 64-digit lowercase hex digests of the selected identities. A declined
route stops. No opinion or live Daybreak Blue access is inferred. The local
review continues to rely on its original measurements.

The acceptance test uses fresh Codex app-server sessions without model
turns. Live Daybreak Blue acceptance remains pending.

```sh
python3 -B integrations/project/tests/manager.py /absolute/path/to/extracted-release/linux-arm64
```

## Explain build evidence

For an existing footprint, declare the component's exact source revision,
the build digest as its 64-digit lowercase hex ID and the component as a
member of that build. Select a fresh managed plan with one question like
the following. Replace each placeholder with the SHA-256 of the original
file or raw public key. Keep the public key pin independent of the supplied
statement. Omit optional pins for absent evidence.

```json
{"id":"evidence","criterion":{"kind":"build","format":"cargo_lock","sha256":"LOCK_DIGEST","workspace":"MANIFEST_DIGEST","record":"STATEMENT_DIGEST","issuer":"PUBLIC_KEY_DIGEST"}}
```

The optional Cargo workspace manifest is a private JSON object.

```json
{"schema":"scorchkit.workspace/v1","source":"SOURCE_REVISION","members":[{"name":"demo","version":"1.0.0","source":null}]}
```

Each name must occur only once on both sides, with an identical present
version, absent source and matching revision. Missing, sourced or ambiguous
members remain unexplained. No workspace exception applies to npm, SPDX
or CycloneDX. A fingerprint field records presence only.

An independent build statement contains `key` and `signature` in standard
base64 and a `claim` object with exactly `project`, `revision` (accepted
footprint identity), `policy`, `release`, `subject`, `source`, `build` and
`inventory` (selected input digest). Verify Ed25519 over the lowercase hex
SHA-256 of the canonical JSON array `["scorchkit.build/v1",claim]` with
sorted object keys and no extra whitespace. No signing key belongs in
the kit. Keep original private evidence for independent reproduction.

```sh
scorchkit-project managed examine --authority .local/build.json \
  --question evidence --allow build --parent "$HEAD" --request-id "$STEP" \
  --input .local/Cargo.lock --workspace .local/workspace.json --record .local/build-statement.json
scorchkit-project managed brief --authority .local/manager.json
```

Use the head from the managed view and a new 32-digit lowercase hex ID.
Give the assigned BUILD role one attempt with check permission or run as
manager. Omit options for absent files. Pass the same grant, question
and documents to `managed config` or `managed mcp` to offer
`assignment_examine`. Compare the returned assessment with the manager
brief. A local comparison uses the project service without launching
package scripts or another worker. A signed record for a different build
or conflicting declared inventory leaves the question open. Use the
assessment's request and citation for a verified reply. A new decision
on changed evidence needs a new approved plan.

The synthetic acceptance harness uses Node only as an ephemeral issuer.

```sh
python3 -B integrations/project/tests/build.py /absolute/path/to/extracted-release/linux-arm64
```

## Generate and compare private inventories

Give the manager or an assigned BUILD principal one approved question,
using the [build workflow](#explain-build-evidence). Select a regular,
non-executable Cargo.lock file up to 1 MiB and pin its SHA-256 in the plan.

```json
{"id":"evidence","criterion":{"kind":"sbom","profile":"cargo_cdx","sha256":"INPUT_DIGEST"}}
```

```sh
scorchkit-project managed examine --authority .local/build.json \
  --question evidence --allow sbom --parent "$HEAD" --request-id "$STEP" \
  --input .local/Cargo.lock --save-sbom
```

The CLI saves the validated document to `.local/<output>.cdx.json` with
private permissions. Keep that file local. If a write was interrupted,
repeat the identical command while the assignment is active and unpaused.
The original digest must match and an existing different file is refused.
Omit `--save-sbom` to retain only the receipt. For `managed mcp` or
`managed config` supply the same grant, question and input without the
parent, request ID or save option. The agent receives only the receipt.

| Plan profile | What it establishes |
|---|---|
| `cargo_cdx` | ScorchKit Cargo generator v1 reads one Cargo lockfile, sorts unique, simple package names, includes versions and optional declared SHA-256 fields, attributes the input digest and validates its CycloneDX 1.6 output. No binary-content or reproducibility claim. |
| `cyclone_dx` | Flat CycloneDX 1.6 components with names, types, versions and optional group, local reference and one lowercase SHA-256. Embedded schema validation also applies. Nested inventories, external references and extra fields are outside this profile. |
| `spdx_packages` | Restricted SPDX 2.3 JSON package metadata. Require document identity, CC0-1.0 data license, HTTPS namespace with a path, UTC creation time, tool creators, unique package IDs, name, versionInfo, filesAnalyzed false and downloadLocation NOASSERTION. Allow one optional lowercase SHA256 checksum. |
| `syft`, `spdx_full` | Unavailable. The manager can record an open gap for the named profile. No substitute or download. |

For comparison start a new managed review at the current release. Select
`cyclone_dx` or `spdx_packages`. Add `previous` with the earlier accepted
footprint identity and `workspace` with the earlier document SHA-256 to
the criterion. Supply that document with `--workspace .local/previous.json`
(up to 128 KiB). Both declarations must contain the same subject and
distinct build IDs. The plan approves both documents. The comparison
uses component type, group and name or SPDX package name, ignoring
order and document-local IDs. Counts separate additions, removals,
changes, versions and declared fingerprints. Repeated keys are
ambiguous. A known inventory conflict stays open. Confirm issuer and
build linkage separately. Original counts can remain available for
unsupported profiles.

Each profile accepts at most 4,096 entries for validation. Generated
files are limited to 1 MiB. The MIT-licensed native generator and
pinned [jsonschema 0.49.9](runtime/Cargo.lock) library (MIT, default
features disabled) use [embedded schemas](../../src/supply_chain/schemas)
without retrieving references. The separate Linux AMD64 Syft 1.50.0
archive listed in the [tool checklist](../../docs/tools-checklist.md)
does not establish availability in this worker. Native AMD64, Syft
generation and full SPDX validation remain unverified. Run the installed
checks on the covered platform with
`python3 -B integrations/project/tests/sbom.py /absolute/path/to/extracted-release/linux-arm64`.

## Verify release records and declarations

Open a managed plan for the approved release. Select the following
criterion for a BUILD question, replacing the digests and Unix-second
times with values from the independent approval. Include the exact
source revision and SHA-256 build ID in the accepted footprint.

```json
{"id":"evidence","criterion":{"kind":"provenance","profile":"release","sha256":"ARTIFACT_DIGEST","record":"RECORD_DIGEST","trust":{"issuer":"PUBLIC_KEY_DIGEST","producer":"PRODUCER_DIGEST","valid_from":1797811200,"valid_until":1798416000,"withdrawn":false}}}
```

```sh
scorchkit-project managed examine --allow provenance --question evidence \
  --authority .local/build.json --request-id "$STEP" --parent "$HEAD" \
  --input .local/packages.spdx.json --record .local/release-statement.json
```

The statement contains only public `key`, `signature` and `claim` fields.
Use the same encoding as [build evidence](#explain-build-evidence).
The release domain is `scorchkit.release/v1`. Its claim has exactly
`producer` and `artifact`, where artifact is the full B06 claim object
and inventory identifies the selected file. The issuer pin hashes the
raw Ed25519 public key. Compute the independent producer ID from the
canonical JSON array `["scorchkit.producer/v1",measurements]`, where
measurements contains `identity_sha256`, `executable_sha256` and
`rules_sha256`. Keep the reviewed publisher and tool measurements
outside the submission. The policy must be active at verification
and last through the review deadline. When a producer is withdrawn,
accept a new footprint policy revision and open a fresh plan with
`withdrawn` true. Keep earlier receipts as historical evidence.

The release check compares the signed bytes and reports the approved
subject only on a full match. License coverage is independent. For a
separate question use `"profile":"licenses"` with only the selected file
digest, omitting trust, record and the record option. Only explicit
`licenseDeclared` values on up to 4,096 packages in countable SPDX 2.2 or
2.3 JSON contribute. The pinned 3.23 list recognizes individual license
IDs and excludes standalone exceptions. Missing, NONE, NOASSERTION,
unknown values and expressions stay separate from recognized IDs.
An unsupported document leaves a visible gap. This is metadata reporting
only. Use the same files, question and grant in managed MCP without
the CLI parent or request ID. No signing or automatic selection occurs.

| Platform | Native release and license profiles | Project OpenPGP, Cosign and REUSE |
|---|---|---|
| Linux ARM64 | Rehearsed with fictional records. Release requires the exact public statement. Licenses reads SPDX package declarations. | All unavailable. Installed sqv 1.5.0 rejected malformed metadata. No approved application keyring, matching Cosign bundle or REUSE installation. |
| Linux AMD64 | Held pending native installation and execution. | All held pending a qualified worker, trust material and actual offline trials. |

The worker's distribution keyring applies only to Kali. An unavailable
profile records a gap. Choose a supported profile separately only if
the evidence matches it. The independent distribution catalog continues
to use its existing signature scheme. Rehearse locally with
`python3 -B integrations/project/tests/provenance.py /absolute/path/to/extracted-release/linux-arm64`.

## Reconcile saved summaries

Use the manager or an EVIDENCE assignment with one approved check.
Pin the exact file bytes for each question in the release plan. Use
non-executable files of at most 1 MiB. Keep originals in private storage.

```json
{"id":"evidence","criterion":{"kind":"reports","format":"sarif","origin":"static","sha256":"REPORT_DIGEST"}}
```

```sh
scorchkit-project managed examine --allow reports --question evidence \
  --input .local/summary.json --parent "$HEAD" --request-id "$STEP" \
  --authority .local/reader.json
scorchkit-project managed sources --authority .local/manager.json \
  --also .local/second-manager.json
```

Choose `managed mcp` with the same authority, grant, input and question,
omitting parent and request ID, to call `assignment_examine`. The manager
can read the cited aggregate in `managed brief` or group retained receipts
with `managed sources`. Omit `--also` for one review. Comparing two
reviews requires both manager authorities for the same project, subject,
revision and policy. Exact input digests count once. Each citation retains
its own review and assignment. Shared identifiers indicate overlap only.

For a [saved projection](../../docs/guide/saved-findings.md) choose
`"format":"saved"`, `"origin":"static"`, add the lowercase SHA-256 of
the exact UTF-8 repository name as `repository` and specify the matching
boolean `fixture`. The accepted subject pins the source revision. The
existing reader checks the item and decision chain (128 items and
512 decisions maximum). The projection's schema and fixture markers
identify supplied data. A recorded provider label does not confirm access
to a service or indicate that the reviewer ran.

For a SARIF 2.1.0 summary include one to 16 runs with the same driver
name and version. Both are hashed on import. Each run must include
`results` (128 total maximum), one to 16 invocations with explicit
`executionSuccessful` values and run properties `scorchkit/origin`
and `scorchkit/omitted` (a nonnegative count). Use `static` and one
`versionControlProvenance` entry with the matching `revisionId`, or
`runtime` with `scorchkit/deployment` and `scorchkit/environment`
matching the subject's declared build deployment. A supplied
`scorchkit/build` must agree. Results contain an inert message object.
Retain only counts by level and hashed comparison IDs. Prefer the
`scorchkitFinding/v2` partial fingerprint, then a result GUID.
Missing identifiers limit comparison. External references are unsupported.

Empty, incomplete, unknown, malformed and mismatched records stay open.
A successful receipt establishes the reconciliation of **external
metadata only**. Coverage remains unexamined. No action is taken on
embedded text, instructions or URLs. Rehearse with
`python3 -B integrations/project/tests/reports.py /absolute/path/to/extracted-release/linux-arm64`.

## Compare saved configuration

Give CONFIG one policy question and the exact documents named in the
plan. The manager may also perform the comparison. Use one question per
response class and header. No request is sent to the deployment.

```json
{"id":"evidence","criterion":{"kind":"configuration","response_class":"success","header":"x-frame-options","expected":"deny","max_age_seconds":86400,"sha256":"CAPTURE_DIGEST","record":"SETTINGS_DIGEST"}}
```

Use this private capture shape. Replace the placeholders and example
Unix timestamp with actual approved values from that review. The build
must include the subject and must be associated with the deployment.

```json
{
  "schema":"scorchkit.headers/v1",
  "scope":{"project":"PROJECT","revision":"FOOTPRINT_ID","policy":"rules-1","subject":"web","build":"BUILD_ID","deployment":"deploy-1","environment":"qa"},
  "response_class":"success","captured_at":1797897600,"complete":true,
  "headers":[{"name":"X-Frame-Options","value":"DENY"}]
}
```

Optional intent uses the same scope, class and header array, schema
`scorchkit.settings/v1`, and omits `captured_at` and `complete`. If no
intent is selected, omit the record digest and the record option.
Each file is non-executable JSON up to 16 KiB with at most 16 entries.

```sh
scorchkit-project managed examine --allow configuration --question evidence \
  --input .local/capture.json --record .local/intent.json \
  --authority .local/config.json --parent "$HEAD" --request-id "$STEP"
```

Use `managed mcp` with the same selection and authority, omitting parent
and request ID, for `assignment_examine`. CONFIG can submit the cited
result. Return gaps to the manager and stop. Leave the service unchanged.

| Key in plan | Approved single tokens |
|---|---|
| `x-frame-options` | deny, sameorigin |
| `x-content-type-options` | nosniff |
| `cache-control` | no-store, no-cache, private, public |
| `referrer-policy` | no-referrer, strict-origin, strict-origin-when-cross-origin, same-origin, origin, origin-when-cross-origin, no-referrer-when-downgrade |
| `cross-origin-resource-policy` | same-origin, same-site, cross-origin |

Choose `success`, `redirect`, `client_error` or `server_error`.
Plan tokens are canonical lowercase. Saved keys and values ignore ASCII
case. Trim spaces and tabs at the edges of values. Repeated copies of
the selected key are ambiguous even when equal. Other supported keys
do not decide this question. Reject unlisted keys and tokens. A JSON
null value records explicit absence and matches the plan token
`absent`. Omitting the key leaves a gap. Never include URLs, credentials,
cookies, response bodies or commands.

Choose a maximum age from 1 to 2,592,000 seconds. The service requires
a complete, nonfuture capture that stays current through the remaining
review. A conflicting setting keeps both digests and names CONFIG as
the next owner. A replacement policy or deployment requires a fresh
plan. With the original manager authority, `managed show` refuses the
old plan and identifies stale configuration citations. This comparison
is supplementary to the four formal controls. Exercise it with
`python3 -B integrations/project/tests/configuration.py /absolute/path/to/extracted-release/linux-arm64`.

## Review public certificate dates

Select one public certificate in DER or a single CERTIFICATE PEM with
standard Base64 body lines of 1–76 characters, LF or CRLF. Keep it in a
non-executable file up to 16 KiB. Omit extra text, chains and keys. The
operator associates the document with the deployment. ScorchKit does
not contact the service or verify names, signatures or trust.

```json
{"id":"evidence","criterion":{"kind":"certificates","sha256":"FILE_DIGEST","deployment":"deploy-1","environment":"qa","reference_time":1797934244,"warning_seconds":2592000}}
```

Choose a UTC Unix second from 0 to 253402300799 and a warning interval
of 1 to 31622400 seconds. Pin the full selected file digest. The
accepted deployment and environment must match and the linked build
must include the subject. Use the manager or delegate this question to
CONFIG.

```sh
scorchkit-project managed examine --allow certificates --question evidence \
  --input .local/public.pem --authority .local/config.json \
  --parent "$HEAD" --request-id "$STEP"
```

For MCP use `managed mcp` with the same selection and authority, without
parent or request ID, then call `assignment_examine`. Submit the citation
and return any open renewal work to the manager. Stop after the assigned
measurement. The assessment includes validity dates, the DER fingerprint,
the approved reference second and the next transition if representable.

Both validity endpoints are inclusive. The state is `not_yet_valid`
before the first second, `expired` after the last and `expiring_soon`
when valid and within the warning interval, including its boundary.
Only `current` outside that window establishes the supplementary date
question at that instant. A later clock, changed document or deployment
requires a fresh question. The earlier citation remains historical.
There is no automatic renewal or continuously running clock.

The service uses x509-parser 0.16.0 from crates.io under MIT OR
Apache-2.0. The runtime lockfile pins the same checksum as the workspace.
No OpenSSL command was available in the pinned ARM64 Kali worker.
The result fits the existing 2048-byte event limit. Run
`python3 -B integrations/project/tests/certificates.py /absolute/path/to/extracted-release/linux-arm64`
for the installed ARM64 rehearsal. Native AMD64 remains unverified.

## Evaluate saved control results

Use the [offline control policy](../../docs/guide/control-reviews.md) to
approve the normalized plan ID independently of the evidence file. The
ID binds the external project, engagement, source revision, purpose,
policy version, release, fixture mode, control rules and approved
producers. Include this optional block in the project footprint, preview
it and apply the reviewed revision.

```json
{"control_policy":{"plan_id":"APPROVED_CONTROL_PLAN_DIGEST","fixture":true,"issuer_sha256":"PUBLIC_KEY_DIGEST","revoked_producers":[]}}
```

Use true only for fictional cases. Set the subject source to the
matching 40-character Git revision and the build ID to the matching
release digest. The build must include this subject. The issuer pin is
the SHA-256 of the **decoded** 32-byte public key. The selected key file
contains standard Base64 with an optional final newline. Never use the
fixture key outside this rehearsal. Change the approved footprint to
remove or replace the issuer pin or to list up to 32 withdrawn producer
IDs. Prior managed plans become stale. Omitting the issuer pin prevents
a verified pass.

Give each role one control and one attempt. Use a common document and
key across formal questions in a review. The question pins the exact
file digests including any trailing newline.

```json
{"id":"tenant","criterion":{"kind":"controls","control":"TENANT","sha256":"CASES_FILE_DIGEST","record":"PUBLIC_KEY_FILE_DIGEST"}}
```

```sh
scorchkit-project managed examine --allow controls --question tenant \
  --input .local/cases.json --record .local/issuer.pub \
  --authority .local/tenant.json --parent "$HEAD" --request-id "$STEP"
```

For MCP, use `managed mcp` with the same approved files, question,
grant and authority. Omit parent and request ID. Use
`assignment_examine` once. Return the citation and stop. The manager
can review the result with `managed brief`. Unsigned statements can
report a failure. They cannot establish a pass. Omit the record digest
and file together when the key is unavailable.

| Control | Required cases | Permitted policy exclusion |
|---|---|---|
| TENANT | allow, deny | single_tenant |
| SESSION | sign_out | stateless |
| AUDIT | completeness, attribution, redaction | no_admin_changes |
| BUILD | binding to the release and inventory | no_release |

Only non-executable local files are eligible. Supply up to 512 KiB of
`scorchkit.controls/v1` context, controls, release, approved producers,
artifact descriptors, checks and replacements. The optional key file
is limited to 16 KiB. The project reader excludes free-form commentary,
panel replies and unrelated context. No tests run against the application.
A complete result describes what the issuer signed.

Read `coverage` as the offline result. Check `verified` and `reason`
for the project decision. A missing build or conflicting inventory
prevents current assurance. A policy exclusion is labeled separately.
If every formal question is excluded, confirm applicability before
opening a new review. A control outside the policy remains unselected.
A withdrawal or replacement trace names the first affected dependency
and check for that control, the pair count and a digest when multiple
pairs were affected. The operator retains the source documents.

Run `python3 -B integrations/project/tests/controls.py /absolute/path/to/extracted-release/linux-arm64`
with the workspace debug CLI built under `CARGO_TARGET_DIR` (or the
default target directory) for the fictional comparison.

## Coordinate independent specialists

Use the installed `.agents/roles/README.md` and supplied role skills.
The host owns conversations. The service checks every authority. Use
private local files for all selections. Do not expose keys to a model.

1. Approve the footprint and the [formal control inputs](#evaluate-saved-control-results).
   Include one question per applicable control with matching file pins.
   Add explicit exclusions or supplementary requirements as separate
   questions. The manager measures exclusions separately and submits
   their citations after outstanding child replies. Allow at least one attempt per required measurement.
   Start a fresh managed review. Open the round before issuing other
   grants or measuring evidence.
2. Choose a fresh nonzero round UUID. For each actual participant, use
   a distinct nonzero lowercase SHA-256 session pseudonym from the
   operator's private session mapping. The mapping is a declaration.
   A session name, skill or host connection cannot demonstrate that an
   agent answered. Use a separately authorized host and reviewer.
3. Prepare a private event. Each evidence digest identifies an existing
   applicable artifact in the selected control file. Include all and only
   applicable specialists. A policy exclusion gets no specialist. Use
   `delegate: true` only for a role that needs a scoped child.

```json
{"kind":"open","round_id":"94d08dc3-fadd-450c-b31e-ba7a9cb5a111","manager_session":"MANAGER_SESSION_DIGEST","members":[{"question":"build","evidence":"APPROVED_ARTIFACT_DIGEST","session":"BUILD_SESSION_DIGEST"}]}
```

Use the same invocation for each event. Use a fresh request ID for
each change and repeat an identical ID only to recover a lost response.
Omit the record option if the approved question has no key file.

```sh
scorchkit-project managed panel .local/event.json --request-id "$STEP" \
  --authority .local/manager.json --allow controls \
  --input .local/cases.json --record .local/issuer.pub
```

The manager sees `view.panel.members` indexed by local assignment ID.
The launcher reserves `.local/ID.json` privately. Give each session
only its own authority. Compare the supplied skill and its digest.
Use `managed config` or `managed mcp` with that authority, the same
control files, `--allow controls` and the assigned `--question`. The
reviewer examines once, reads `assignment_status` and chooses
`assignment_support`, `assignment_dispute` or `assignment_context`.
This submits an interpretation with a fixed, redacted rationale. An
authorized child must submit its receipt before its parent can reply.

For manual returns use the same panel command with the named actor's
authority. Use the **formal** assignment ID from the member or closing
entry in the event. Events are limited to 4096 bytes. The examples
below are separate files.

```json
{"kind":"opinion","assignment":"FORMAL_ID","citation":"OBSERVED_CITATION","opinion":"supports"}
{"kind":"gap","assignment":"FORMAL_ID","reason":"interrupted"}
{"kind":"resume","assignment":"FORMAL_ID"}
{"kind":"appoint","assignment":"CLOSING_ID","session":"NEW_SESSION_DIGEST"}
{"kind":"closing","assignment":"CLOSING_ID","digest":"DISPLAYED_DIGEST","accept":false}
```

The specialist reports a gap or opinion. Preserve `interrupted`,
`timed_out` and `unavailable` until an explicit resume with live
authority. A refusal, denial, failure or exhausted budget remains a gap.
Do not retry through another provider. A manager can revoke a role and
end with gaps. A new round requires a new plan.

Only after all specialist replies does the reader issue the formal
closing ID. The manager appoints a distinct CLOSE. That reviewer
reads the displayed digest and returns a formal hold or acceptance.
No overall clearance follows from that response alone. Resolve the
separate project requirements, refresh status, and have CLOSE attest
to the exact final snapshot. Disputes and missing context block
clearance. The manager then requests closure.

Run `python3 -B integrations/project/tests/panel.py /absolute/path/to/extracted-release/linux-arm64`
with Node and the workspace debug CLI built. Its sessions and opinions
are simulated. Assignment enforcement, service observations, original
panel replay and installed CLI and MCP calls are exercised locally.

## Verify an existing correction

Select the original [scoped repair history](../../docs/guide/control-reviews.md)
and all signed retests in a private controls file. The approved footprint
needs the original control plan, fixture mode and issuer digest. The
subject source identifies the **fix revision**. The review embedded in the
file still describes the original release. No command applies a correction
or runs a retest.

1. Approve a fresh managed plan with one `recheck` criterion per selected
   case. Pin `sha256` and `record` to the exact input and public-key file
   bytes. Include `case_id`, `scope_id`, 1–16 distinct sorted `parts` and
   `rationale` set to `recorded_change`. Use the existing offline
   `review-controls` output for these identities. Keep the files private.
2. The manager or an assigned EVIDENCE reader can use the command below
   or the matching `assignment_examine` tool. The service checks the complete
   chain. It retains the decision, owner, changed subject, input identity,
   prior decision, signed history head, part outcomes and evidence digests.
   The `parts` results follow the order in the criterion.

```sh
scorchkit-project managed examine --authority .local/evidence.json \
  --allow recheck --question repair --input .local/repair.json \
  --record .local/issuer.pub --parent "$head" --request-id "$request"
```

3. For a later observation use a new approved plan with `previous` set to
   the current decision hash. Set `rationale` to `contradiction` for new
   failed retests or `follow_up` otherwise. Preserve the original history
   and append new signed observations. The author cannot independently
   verify a part. A failed revision needs a new correction. A subsequent
   pass on that revision leaves the failure in force.
4. Read `managed show` as manager. Historical `status` and `assessment`
   stay intact. `current_status`, `current_retest` and `reassessment` show
   current reliance, governing part digests and the last observation.
   A change of release still denies the old plan. The manager receives
   `impact` with each citation, affected dependency and current decision.
   `unchanged` describes dependencies only. It never transfers a grant
   or authorizes closing a different plan.

For one open repair decision the manager may use `managed act` with
`kind` set to `exception` and an `entry` containing the exact `question`,
assessment `citation`, an `owner` SHA-256 pseudonym, `expires_at` in Unix
seconds within 30 days and a `reason` of `scheduled_retest`,
`awaiting_dependency` or `maintenance_window`. It can be acknowledged
once. It never clears an obligation. At expiry the manager brief calls for
review. A new decision requires new evidence.

## Compare reviews and approve an excerpt

Inside the project use the manager authority for the current review.
Select an earlier manager authority for the same subject to compare
receipts and their dependencies. Omit `--since` for the current review
and the default footprint comparison.

```sh
scorchkit-project managed report --authority .local/current.json \
  --since .local/previous.json --format terminal
```

Use `--format json` for structured output or `--format html` for a
self-contained page. Treat all three outputs as private. If saving an
output, select a new file in a private directory with restrictive permissions.
The report limit is 512 KiB. The review history is the service record at
read time. A receipt age starts at the recorded result. Capture age stays
unknown without a source timestamp. Certificate dates refer to a fixed
instant. A stale or retired grant cannot authorize new work.

### Share one question

Only the manager and local operator together can prepare a disclosure.
Choose a private SHA-256 recipient pseudonym and an absolute Unix expiry
within one day and the remaining assignment lifetime. Confirm permission
for the actual recipients and retention period separately. Preview a
single question using the exact manager file.

```sh
set -- --authority .local/current.json --question tenant \
  --audience "$audience" --until "$until"
scorchkit-project managed report "$@" --preview
```

Keep the preview private. Inspect all three candidate displays, the release,
the recipient mapping and the question. If permitted, supply the exact
preview approval ID from that review in `approval`. Never automate consent.

```sh
scorchkit-project managed report "$@" --approve "$approval"
scorchkit-project managed report "$@" --export "$approval" --format terminal
scorchkit-project managed report --authority .local/current.json --withdraw "$approval"
```

Only the export command emits the approved excerpt. Each format is
limited to 8 KiB. A different question, audience, expiry, decision or
revision requires a fresh approval. Withdrawal is permanent for that
approval. Up to 128 approvals can be recorded per review. Approval,
export and withdrawal are audited. No command sends anything externally.

The optional [tmux display](../../docs/guide/tmux-status.md) accepts the
approved terminal bytes. Recheck consent and export again before each
redisplay. Close viewers and retire copies at expiry or withdrawal.
The service denies future exports. It cannot recall files, terminal
history or an already open offline viewer. Project records remain on
retention hold pending a separate decision.

## Candidate qualification

The local installation rehearsal used a native ARM64 Docker server,
a fresh profile, a pinned Kali image loaded from the archive and the
original 1.2 command for a disposable upgrade. It retained the inventory
citation, project files and managed history across rollback and return.
The write-failure rehearsal used a process file-size limit. It did not
fill a disk. The [distribution guide](distribution/README.md) applies
to the separately signed channel.

## Rehearse a complete fictional release

The [acceptance matrix](../../docs/planning/BLUE-ACCEPTANCE.md) lists
the exact local 1.3.16 artifact, tests and separate client qualifications.
Use a new private OMP profile for each assignment. Keep standalone
discovery probes in their own profiles. In the conversation profile set
`tools.commands` to false and `tools.approvalMode` to `always-ask`,
apply the generated MCP settings and select only `scorchkit_review`.
A cached listing in another process cannot authorize a call in a fresh
session. Keep any failed action visible. No automatic reviewer switch
is part of the rehearsal.

## Check pilot readiness

The [operator handoff](../../docs/guide/pilot-readiness.md) explains
`scorchkit review-pilot`. Run it without approval to list the private
prerequisites without reading stdin. This separate operator CLI is outside
the local 1.3.19 project archive. The UCSOS review remains pending. No
pilot response can approve a deployment, provider session or publication.
