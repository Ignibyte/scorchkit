# ScorchKit Console

`scorchkit-console` is an optional local Rustal frontend for ScorchKit's authenticated v1 control
API. It is deliberately outside the root Cargo workspace: building ScorchKit core does not locate
or compile Rustal, and the console has its own lockfile.

## Prepare the console dependency

From the ScorchKit checkout, use a trusted local Git bundle containing the
approved Rustal commit. Keep the original bundle outside the build directory.
Set `CONSOLE_BUNDLE` to its absolute path. For a fresh build directory run

```sh
(
    set -eu
    test ! -L target
    test ! -e target/console-source
    test ! -L target/console-source
    git bundle verify "$CONSOLE_BUNDLE"
    git clone --no-checkout "$CONSOLE_BUNDLE" target/console-source
    git -C target/console-source sparse-checkout set --cone .sqlx crates examples/bookmark-site
    git -C target/console-source checkout --detach 8b741c4c0e4c87542dea575aea9be9acfa3bf728
    bash bin/console.sh preflight
)
```

The helper requires a physical checkout under this repository, the exact
approved commit and clean dependency sources, workspace manifest and SQLx
metadata. It rejects linked directories. The location is fixed even with
a separate `CARGO_TARGET_DIR`. The checkout is disposable. Recreate it
from the trusted bundle if a clean operation removed it. Leave other
projects alone. The standalone Docker kit has no console dependency.

Start ScorchKit's control API with its normal bearer-authenticated loopback configuration. Then set:

```text
SCORCHKIT_CONSOLE_CONTROL_URL=http://127.0.0.1:7444
SCORCHKIT_CONSOLE_ENGAGEMENT_ID=<the exact configured engagement UUID>
SCORCHKIT_CONSOLE_TOKEN_ENV=SCORCHKIT_CONTROL_TOKEN
SCORCHKIT_CONTROL_TOKEN=<the same 32–4096 byte bearer value used by the control API>
```

Optionally set `SCORCHKIT_CONSOLE_BIND`; it defaults to `127.0.0.1:7445` and rejects non-loopback
or port-zero values. Run `bash bin/console.sh run`, then open the exact displayed/configured local
origin. The browser never receives the control URL or bearer.

The engagement panel is read-only by design. Target registration and run selectors are restrictions
inside the configured engagement, not authorization to widen it. Project target, job lifecycle, and
finding-triage mutations are sent as exact control API commands after Host, Origin, body, and CSRF
checks.
