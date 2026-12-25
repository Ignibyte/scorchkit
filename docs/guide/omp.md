# Run a synthetic review in OMP

For ordinary questions about a saved report, see the
[project reader](reader.md). This page covers the older panel rehearsal.

[Why we use OMP](../../README.md#why-we-use-omp) describes the maintainer’s experience with the previous harness.

The [native extension](../../integrations/omp/extension.ts) opens a local dashboard in
OMP 19.8.4 on Apple silicon. It runs a manager, four specialist sessions and a
separate closing review on the bundled synthetic records. Rust determines the
formal outcome. The panel simulates reviewer replies locally. It never
contacts a live model or runs a target check.

Each review, resume and close invocation writes a private
[review record](review-records.md) under the installed package. Keep the
printed run digest separately for offline verification. The record includes
synthetic prompts, attempted structured returns and their outcomes.

## Conversation and the offline panel

For a conversation about a saved record, the operator can use DeepSeek
in a separate OMP chat. In the [two-reader comparison](reader-comparison.md)
the operator provided one approved fictional summary to each client.
Codex provided an independent reading with Daybreak Blue requested.
The [tmux windows](tmux-status.md) reproduced the saved answers offline.
Neither chat was started by the panel.

For the repeatable **local rehearsal** below, use the installed extension
and its `/scorch` commands. It handles ordinary questions locally by
showing help. Four simulated specialist opinions and a closing reply
still leave both cases open in the [example](../planning/REVIEW-ACCEPTANCE.md#what-the-operator-should-see).

## Install in a private directory

Use Node 24 or newer, macOS with sandbox-exec, tmux, jq and a trusted checkout.
Use an executable volume with enough room for copies of both binaries. Obtain
[omp-darwin-arm64 from the pinned release](https://github.com/can1357/oh-my-pi/releases/tag/v19.8.4).
The installer checks SHA-256
`cf46730001de879bbceafdfbd7f1d915bf09ba3be5df55bb8c8eee8b42687bc8`
before using OMP. Follow local software approval requirements.

From the repository root, set `OMP_BIN` to the downloaded file. The following
example trusts a fresh local Rust build. For a distributed binary supply an
independently approved digest instead. Keep the release pin separately.

```sh
umask 077
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/private/tmp/scorchkit-target-$(id -u)}"
cargo build --locked --all-features --bin scorchkit
engine="$CARGO_TARGET_DIR/debug/scorchkit"
engine_pin=$(shasum -a 256 "$engine" | cut -d' ' -f1)
home=$(mktemp -d /private/tmp/review.XXXXXXXX)
app="$home/app"
pin=$(node integrations/omp/install.ts "$app" "$OMP_BIN" "$engine" "$engine_pin")
printf '%s\n' "$app" "$pin"
node "$app/launch.ts" "$pin" doctor
node "$app/launch.ts" "$pin"
```

Use short canonical paths for the private socket. The example directory is
temporary. For retention choose a durable, private parent with mode 0700.
Use the launcher for every session, including after a restart. It checks the
pin against the packaged files, binaries and compiled role inventory. Treat
the installed launcher, Node and local account as trusted. A digest cannot
authenticate a replaced launcher or detect replacement of all local history.

## Rehearse a refusal and restart

Use `/scorch` commands in the offline panel and `/quit` or `/q` to exit.
Ordinary text and unrecognized commands display local help without starting
a model request. If an older installation shows
provider retries or `EPERM` after a question, quit it and install the updated
package in a new directory. Keep the network restrictions in place.

Type these commands into OMP. Wait for each dashboard update.

```text
/scorch doctor
/scorch models
/scorch review sample 8 refusal
/scorch status sample
/scorch gaps sample
/scorch usage sample
/quit
```

Three opinions return. SESSION declines without giving a reason. Start
`node "$app/launch.ts" "$pin"` again and continue.

```text
/scorch project sample
/scorch resume sample
/scorch agents sample
/scorch evidence sample
/scorch close sample
/scorch decisions sample
/scorch report sample
/scorch usage sample
/quit
```

Only SESSION runs again. A separate close becomes eligible after four replies.
The report still shows zero verified controls and two open cases. No opinion,
closing summary or successful replay grants sign-off. Use the reported file
to compare the saved Rust result independently. For this sequence the file
is generation 15.

```sh
frame="$app/rounds/sample/15.json"
jq .request "$frame" | "$engine" review-controls --fixture > "$home/replay.json"
diff -u <(jq -S .report "$frame") <(jq -S . "$home/replay.json")
```

Use bash or zsh for the comparison. A zero exit and empty diff indicate
matching reports. Retain the head digest shown by `report` outside the
installation if later rollback detection matters.

## Operator choices

- `review NAME [ATTEMPTS] [SCENARIO]` creates a fresh named round. Start with
  a lowercase letter, then use lowercase letters, digits or hyphens up to
  24 characters total. The default budget is eight child launches, including
  attempts that stop before returning. The allowed range is 1–12.
- `normal` is the default. Try `hold` or `duplicate` to stop at the manager.
  SESSION simulations include `refusal`, `denied`, `rate`, `unavailable`,
  `timeout`, `wrong_model`, `malformed`, `forged`, `oversize`, `conflict`
  and `mismatch`. Only the first requested attempt gets that simulation.
- `resume NAME` explicitly requests the remaining specialists. An interrupted
  dispatch keeps its attempt. Check `status` and `usage` before resuming.
  A held or missing manager decision or changed evidence requires a fresh name.
- `close NAME` starts a separate closer once all four opinions have returned.
  Reserve one attempt for this command.
- `project`, `agents`, `evidence`, `decisions`, `gaps`, `status`, `report` and
  `usage` each take the name. Usage estimates divide serialized bytes by
  four and round up. Worker times can overlap. No charges are measured.
- For scripting, pass the same words without `/scorch` after the launcher's
  pin. Only one controller may own the package. An operation that records a
  gap can succeed. Read the formal report before drawing conclusions.

### How many attempts does a round need?

The normal path needs six launches for a manager, four specialists and
a closer. A single refusal followed by a successful retry needs seven.

| Dashboard | Next action |
|---|---|
| Specialist missing and attempts remain | Use `resume NAME` to request the outstanding work. |
| Four opinions and `closer pending` | Use `close NAME`. |
| `CLOSE budget_exhausted` | Start a new named round with enough attempts. The formal report still records a pending close. |
| `closer returned` | Read `report NAME`. A closing opinion grants no release approval. |

## Upgrade, rollback and evaluation

Keep the old package and pin together with its private rounds under operator
custody. Install a reviewed release in a fresh sibling directory, run doctor
and repeat the rehearsal. Switch the launcher path and pin together. To roll
back, quit the new UI and use the old pair. Never copy a checkpoint between
releases. Retain historical exports in their original format. The
[general host migration](review-host.md) remains available independently.

Run `node integrations/omp/test.ts "$OMP_BIN" "$engine"` on the qualified Mac.
Gate 23 runs this suite there and exercises signed repair and reopening through
the Rust CLI on all delivery hosts. See the [rehearsal record](omp-rehearsal.md)
and [architecture decision](../architecture/host-readiness.md#omp-for-synthetic-rounds).
