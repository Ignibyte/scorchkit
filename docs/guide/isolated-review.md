# Run the inventory client in an isolated Linux service

The [managed review](managed-review.md) can run with a private, local client.
The client reads the catalog, opens or resumes the host's exact review, selects
one module, collects its result, checks the citation and records a decision.
It has no model or network dependency. A valid count closes as achieved. Missing
evidence closes as unmet. The operator reads the decision from the service
afterward. A successful process exit alone cannot establish a count.

## Trust and prerequisites

Use a dedicated Linux system with a system service manager, cgroups, seccomp,
mount namespaces and a local PostgreSQL Unix socket. The tested guest used
Ubuntu 24.04, systemd 255 and aarch64 Linux. Run the isolation check on the
intended machine before providing real input. Avoid containers that silently
ignore systemd protection directives.

The trusted operator controls the binaries, unit files, configuration and
service credentials. The broker runs ScorchKit as a dedicated non-login
account named `scorch-review`. It holds one team lease, one role and one
input binding. The separate client receives a bidirectional stream from
systemd. A root-owned directory and mode 0600 socket keep other local users
out. The socket accepts one connection at a time. No TCP listener is required
by either unit.

The client has a dynamic user, a static executable in a private root, one
task, a read-only runtime directory and no permission to open files, create
sockets, start children or access the broker environment. The broker permits
Unix sockets, uses a private network, and limits writes to the object root
and private scratch space. Both services cap memory, CPU, open descriptors
and lifetime. These limits apply to these units only. The administrator,
kernel, database and broker are trusted. Other shells or separately launched
agent processes are outside this boundary.

## Prepare the profile

Build on the target Linux architecture. Inspect the client with `file` and
require a statically linked executable. Keep the same build profile when
installing the named artifacts below.

```sh
cargo build --locked --features team,mcp --bin scorchkit
cargo rustc --locked -p scorchkit-mcp --example inventory-client -- -C target-feature=+crt-static -C strip=symbols
rustc --edition 2021 -Dwarnings -C target-feature=+crt-static -C strip=symbols \
  deploy/managed-review/isolation-check.rs -o isolation-check
file "${CARGO_TARGET_DIR:-target}/debug/examples/inventory-client" isolation-check
```

1. Use an administrator-provisioned `scorch-review` account and group, separate
   from developers and clients. Reserve `scorchkit-client` for systemd's dynamic
   identity. Use a dedicated local database and peer authentication. The role
   must own the migrated project database and have no cluster administration
   privileges. Restrict its database access to the provisioned cell.
2. Install the trusted broker as `/usr/local/libexec/scorchkit` owned by root,
   mode 0555. Use a new root-owned directory `/var/lib/scorchkit-client` mode
   0755 with empty subdirectories `proc`, `sys`, `dev`, `tmp`, `var`, and `run`.
   Install only the chosen static binary at `/var/lib/scorchkit-client/client`
   as root, mode 0555. Do not copy a shell, library tree, keys or source into it.
3. Prepare a [team profile](../architecture/config.md#authenticated-team-profile)
   in `/etc/scorchkit-review/team.toml` owned by root, group `scorch-review`,
   mode 0640. Use one cell, one active engagement and one binding for the
   broker. Set its token environment name to `SCORCHKIT_TEAM_REVIEW_TOKEN`.
   Create `/var/lib/scorchkit-review/objects` mode 0700 owned by `scorch-review`.
   Use only this exact canonical path in allowed scope. Grant `local-state`
   with passive and active-safe for review edits. Add `code-scan` for Cargo
   or npm. Omit remote scopes and all external-tool grants.
4. With the broker stopped, use an authorized operator and the same cell to
   [retain the inventory](managed-review.md#prepare-a-review). Record the
   returned digest. Release the team API lease before starting the broker.
   The provisioner and independent reader may use separate private profiles.
5. Set `/etc/scorchkit-review/session.env` to root-owned mode 0600 under a
   root-controlled parent. Use plain environment assignments, one per line.
   Include the cell's exact database environment name with a Unix-socket URL
   such as `postgresql:///inventory?host=/var/run/postgresql`, the configured
   key name with the cell's base64 key, and the matching bearer in
   `SCORCHKIT_TEAM_REVIEW_TOKEN`. Never give this file to the client.
   Include `REVIEW_NAME`, `REVIEW_DIGEST` and `REVIEW_MODULE`. Use a fresh
   name, the lowercase SHA-256 and a single module ID. Omit unrelated
   bindings, logging overrides and credentials.
6. Review the [three unit files](../../deploy/managed-review/) and install
   them as root-owned files under `/etc/systemd/system/`. The profile uses
   the merged `/usr/lib` library layout and `/run/postgresql`. Check paths
   on your distribution. Keep the socket stopped between reviews. Never
   expose the socket through a relay or a web server.

## Verify the boundary

Start with a disposable cell. Upload a synthetic npm inventory such as
`{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"version":"1.0.0"}}}`.
Choose `REVIEW_NAME=isolation-check` and `REVIEW_MODULE=npm_lock`. Set the
digest to the retained bytes. Install the static `inventory-client` as
`client` and use an operator binding for this first run.

```sh
sudo systemctl daemon-reload
sudo systemctl start scorchkit-review.socket
sudo stat -c '%a %U %n' /run/scorchkit-review /run/scorchkit-review/mcp.sock
sudo systemctl start --wait scorchkit-client.service
sudo systemctl show scorchkit-client.service -p Result -p ExecMainStatus
sudo systemctl stop scorchkit-review.socket
```

Verify 0700 and 0600 respectively, both owned by root. Confirm success and
exit status 0. Check the service manager for rejected or unknown directives.
Use the [read-only export](managed-review.md#read-or-export) with an independent
reader and verify exactly one observed path at revision 5. Rerunning the
same operator session must preserve that revision. An interrupted or
unrelated review requires an operator decision.

With the socket stopped, switch the broker to a reader binding and install
the static `isolation-check` as `client`. Repeat the commands. This client
requires the disposable name and saved revision above. It checks credential
absence, inaccessible host paths, denied writes, socket and process creation,
a rejected oversized envelope, denial of a different name and an authorized
read. The broker logs an oversized-message rejection during this exercise.
Treat a failed check, unavailable isolation feature or unexpected session
result as a deployment failure. Stop the socket before investigating.

## Run and retire a real inventory

Restore the static `inventory-client`, the operator profile and the approved
binding. Repeat the run commands. Review the saved result and any gap with a
separate reader. Keep separate names for distinct lockfiles. The reference
client expects one pinned module, a fresh name or its own identical open,
and at most 2 MiB per reply. It stops on conflicts. The broker's limits are
64 KiB per input line and 8 KiB per nested review request, further bounded
by the configured team body limit.

Stop the socket and both services before rotating the binding or changing
files. Remove temporary credentials and private exports when their purpose
ends. Use the team's retention procedure for retained objects and keep
required decryption keys through expiry. Remove test cells separately from
production data. A local trial grants no permission to publish results.
