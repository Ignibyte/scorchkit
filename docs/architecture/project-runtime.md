# What runs in a ScorchKit project

Start with [the project guide](../../integrations/project/README.md) for installation.
Verify the local archive against a separately trusted digest before installation.
The local project kit packages a host launcher and four Linux images.
Only two services live for the duration of a project session.

| Component | Where it runs | What it owns |
|---|---|---|
| [ScorchKit Core](../../crates/scorchkit-core/Cargo.toml) | Linked Rust library | Shared data types and rules. It has no process or service of its own. |
| [`scorchkit`](../../Cargo.toml) | Separate operator installation | Full operator CLI, including saved review commands. The kit does not ship the full CLI. |
| [`scorchkit-project`](../../integrations/project/package.py) | Host | Checks managed files and pinned image identities, manages Compose and starts bounded jobs through local Docker. |
| [Project runtime](../../integrations/project/Runtime.Dockerfile) | Debian bookworm slim, Compose service `engine` | Checks requests, assigns work, validates results and records decisions. Runs as UID 65534. |
| [PostgreSQL 16](../../integrations/project/template/compose.yaml) | Alpine, Compose service `db` | Holds project history on the project's named records volume. |
| [Measurement worker](../../integrations/defense/Dockerfile) | Temporary headless Kali container | Measures one selected inventory and exits. No project directory, database volume, network connection or persistent session. |
| [Report builder](../../integrations/project/Builder.Dockerfile) | Temporary Rust toolchain on Debian bookworm slim | Receives custom report sources, compiles a WebAssembly module in temporary storage and returns bytes. |

Since the local 1.3.17 kit the service starts `scorchkit-runtime serve`.
Its `request` and `ready` commands use the private socket. The Kali image
starts `scorchkit-worker` for application inventories. For compatibility,
`scorchkit` inside the runtime and `scorchkit-defense` inside Kali each
link to that image's single project binary. Neither link installs a host
command. The optional [standalone defense launcher](../../integrations/defense/README.md)
is still called `scorchkit-defense` on the host.

A managed status report renders inside the runtime. Only a custom module
build needs the separate compiler.

## Follow one inventory receipt

```text
host project                   engine container             db container
launcher ── begin ────────► request → private socket → serve ──► attempt
         ◄──────────────────── decision and binding
    │
    └─ if approved, send bytes on stdin ──► disposable Kali worker
         ◄───────────────────────────────── counts and citation
launcher ── finish ───────► request → private socket → serve ──► outcome
         ◄──────────────────── verified receipt
reviewer ── submit receipt and citation via launcher ──► serve ─► review
```

1. An operator selects the project, input and allowed operation. A managed
   assignment further limits the question, authority, lifetime and budget.
   An installed client or a cached tool list cannot grant permission.
2. The [launcher](../../integrations/project/installer/containers.py) checks
   the storage binding and runtime image. Docker exec carries a request to
   a client inside the engine container. The client connects to
   `/tmp/project.sock`. The service connects to PostgreSQL over a separate
   shared Unix socket. Neither service publishes a TCP port.
3. The [session](../../integrations/project/installer/capabilities.py) asks
   the runtime to begin. A denial or replay needs no new container. On a
   fresh approved attempt the host starts the pinned worker with a read-only
   filesystem, no added mounts, all capabilities dropped and limits on
   time, memory, CPU, processes and output. The worker has no Docker access.
   The separate worker package inventory uses a fixed, time-limited
   `dpkg-query` in that same image.
4. The launcher rechecks the input and session. For application inventory
   it sends the selected bytes and measurement to the
   [runtime](../../integrations/project/runtime/src/worker.rs) for validation.
   A failed or interrupted attempt does not establish a result. A completed
   receipt supports only its stated measurement. In a managed review the
   assigned reviewer submits the matching receipt and citation. This can
   be a delegated child. In the bundled example the manager does it.
5. In the [fictional example](../../README.md#try-the-local-candidate-without-a-model)
   two packages are observed. Tenant isolation, session behavior and audit
   coverage remain open. An agent's interpretation stays separate from
   the measurement.

## Stop, resume or change versions

Use the matching launcher in the project directory. `down` removes the
services and retains the records volume. `up` checks the storage binding,
starts the database and runtime, and obtains fresh status. Reopen the
current brief with the operator-provided authority. A restart does not
renew an expired assignment or replenish a spent attempt.

Keep the project at its original absolute path. Preserve the entire tree,
including private `.local/` identity,
operator authority and any assignment files, the `.scorchkit/storage.json`
binding, selected inputs, custom modules and the original database volume.
Keep the previous kit and a verified backup of the stopped database before
an upgrade. An inventory export alone omits managed work. Follow
[upgrade and rollback](../../integrations/project/README.md#upgrade-and-rollback)
if the launcher, storage or release no longer matches. Keep private files
out of model prompts and source control.
