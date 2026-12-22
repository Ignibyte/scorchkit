# First start

If you ran `scorchkit-project create NAME`, enter that folder. The
private database and service are already running. The command verifies
the local Linux ARM64 payload and includes the headless Kali worker.
The worker runs only during explicitly granted operations. No client,
provider account or host configuration is needed for CLI review.
Run `scorchkit-project doctor` to see host availability and the scope of
earlier tests. A connected client still needs a valid assignment.

## Local manager example

Use an empty fictional project. No model account is needed for the CLI.

```sh
scorchkit-project up
scorchkit-project managed example
```

Review the proposed footprint. To accept the example, copy its five-minute
approval into `APPROVAL`. It opens one hour of review time with a single
inventory attempt. The original private project volume retains the review.

```sh
scorchkit-project managed example --approval "$APPROVAL"
scorchkit-project managed brief --authority .local/manager.json
```

To configure a new project-local Codex registration, explicitly grant
the fixed example input. Inspect the command without `--install` first.

```sh
scorchkit-project managed config --authority .local/manager.json --host codex --install \
  --question inventory --allow inventory_scan --format cyclone_dx \
  --input modules/custom/example-report/fixtures/inventory.json
```

Open this folder in a trusted Codex client. Try “What changed in this
release? Run the approved inventory check once, cite its result and tell
me what still needs evidence.” Expect two packages and open tenant, session
and audit questions. A project registration does not configure an account
or verify Daybreak Blue access. Without a client, use `managed step` with
the same input, question, format, grant and authority, the head from the
brief as `--parent` and a fresh 32-digit lowercase hex `--request-id`.
Then repeat `managed brief`.

## OMP inventory example

If you already use OMP, keep your current model. Otherwise choose an
account with `omp setup` outside this folder first. See
[provider choice](configuration.md#provider-choice) for custom models.
Then run these commands from this folder.

```sh
scorchkit-project up
scorchkit-project doctor
omp
```

Use a native OMP installation with a configured account. Approve only
project files you trust. In OMP, ask for the project name, supported
inputs and open questions. The initial inventory is empty. Quit OMP and
try a two-component local fixture.

```sh
scorchkit-project observe --format cyclone_dx modules/custom/example-report/fixtures/inventory.json
scorchkit-project status
scorchkit-project test-report example-report
scorchkit-project report example-report
omp
```

Ask “What was the latest count? What does it establish?” Compare the
answer with the citation in the status output. When the services are
already running, just return to this folder and run `omp`. After a
shutdown, run `scorchkit-project up` to resume. You can stop the
containers with `scorchkit-project down`.
