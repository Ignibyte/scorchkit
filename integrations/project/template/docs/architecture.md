# Application layout

The local ARM64 kit has one host launcher and four Linux images. The
full `scorchkit` operator CLI is a separate installation. This project
uses the matching `scorchkit-project` command from the host.

| Component in `doctor` | Expected state | What runs |
|---|---|---|
| `launcher` | `running` | `scorchkit-project` checks files and starts services and approved jobs through local Docker. |
| `runtime` | `healthy` | `scorchkit-runtime` checks authority, inputs and limits, validates results and records decisions. |
| `database` | `healthy` | PostgreSQL holds project records on the original volume. |
| `worker` | `image_verified` | A temporary Kali container runs `scorchkit-worker` for one selected inventory. |
| `builder` | `image_verified` | A separate temporary Rust container runs `sh` with the `build-module` script to compile a custom report. |

Only the runtime and database stay up. They share a project socket
volume. Neither publishes a port. The launcher talks to the runtime
through a client inside the container and a private Unix socket. The
operator can run `scorchkit-project doctor` to check the current project.
It can load missing pinned images locally. It never starts a worker,
compiles a report or verifies a model session.

## From assignment to evidence

1. Read the current [role and scope](agent-guide.md). A detected client,
   available image or cached summary does not grant permission.
2. For a granted inventory check the runtime records the attempt. The
   launcher sends the selected bytes to a fresh worker without a network
   or project mounts. The worker returns counts and a citation. It exits
   without access to project history.
3. The runtime checks the input and result before recording the outcome.
   Cite the accepted receipt for its original question and image. Return
   it through the assigned interface. A count alone cannot establish what
   shipped or whether a control passed.
4. A formal assessment of saved evidence uses the runtime. A custom
   report build uses the separate compiler. Neither action stands in for
   a worker receipt. Keep reviewer opinions separate from all three.

## Preserve the project

Keep the original folder at its absolute path, including the private
`.local/` state, storage binding and operator-selected inputs. Keep the
database volume with it. The service records evidence and decisions.
Preserve the original input files separately for reproduction. An
inventory export omits managed history and authority.

Native clients own their conversation histories. Use `workspace/` for
approved handoffs. Keep credentials, private paths, registrations,
authority files and raw records out of model messages.
