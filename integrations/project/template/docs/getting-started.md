# First start

If you ran `scorchkit-project create NAME`, enter that folder. The
private database and service are already running. The command verifies
the local Linux ARM64 payload and includes the headless Kali worker.
The worker runs only during explicitly granted operations. No client,
provider account or host configuration is needed for CLI review.
Run `scorchkit-project doctor` to see host availability and the scope of
earlier tests. In [components](architecture.md), look for healthy runtime
and database services and verified worker and builder images. A connected
client still needs a valid assignment.

## Local manager example

Use an empty fictional project. No model account is needed for the CLI.

```sh
scorchkit-project up &&
scorchkit-project managed example
```

Review the proposed footprint. To accept the example, copy its five-minute
approval into `APPROVAL` using `read -r APPROVAL` in this shell. It opens one hour of review time with a single
inventory attempt. The original private project volume retains the review.

```sh
scorchkit-project managed example --approval "$APPROVAL" &&
unset APPROVAL &&
scorchkit-project managed brief --authority .local/manager.json
```

Choose **one** route for the approved attempt.

### CLI with no model

In Bash or Zsh with jq and OpenSSL, run the following once from the
project root. It checks the current question and submits the matching
receipt and citation. Stop on any failure. Keep `.local/` private.

```sh
(
  set -euC
  set -o pipefail
  umask 077
  manager=.local/manager.json
  parent=$(scorchkit-project managed brief --authority "$manager" | jq -er '.brief.head')
  step=$(openssl rand -hex 16)
  scorchkit-project managed step --authority "$manager" --parent "$parent" \
    --request-id "$step" --question inventory --allow inventory_scan \
    --format cyclone_dx --input modules/custom/example-report/fixtures/inventory.json \
    > .local/inventory-check.json
  jq -e --arg step "$step" '
    select(.receipt.attempt.request == $step and .result.citation != null)
    | {kind:"submit", question:"inventory", worker:$step, citation:.result.citation}
  ' .local/inventory-check.json > .local/inventory-reply.json
  scorchkit-project managed act .local/inventory-reply.json \
    --authority "$manager" --request-id "$(openssl rand -hex 16)"
  scorchkit-project managed brief --authority "$manager"
)
```

The brief should show two packages and open tenant, session and audit
questions. An empty attempt budget rules out another check.

### Optional Codex route

To configure a new project-local Codex registration, explicitly grant
the fixed example input. Inspect the command without `--install` first.

```sh
scorchkit-project managed config --authority .local/manager.json --host codex --install \
  --question inventory --allow inventory_scan --format cyclone_dx \
  --input modules/custom/example-report/fixtures/inventory.json
```

Open this folder in a trusted Codex client. Try “What changed in this
release? Run the approved inventory check once, submit its receipt, cite its result and tell
me what still needs evidence.” Expect two packages and open tenant, session
and audit questions. A project registration does not configure an account
or verify Daybreak Blue access.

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
