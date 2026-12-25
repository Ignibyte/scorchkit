# ScorchKit files on this Mac

Ordinary `omp` uses the selected project folder. Keep the complete
[project kit](../../integrations/project/README.md), the project's
private identity and storage binding, and the matching Docker volumes.
`scorchkit-project backup` exports observations. Save workspace notes,
module source and original inputs separately.

The [inventory review](omp-inventory.md) uses the installed Mac launcher,
the original checkout and the `scorchkit` Lima guest. Keep the checkout at
its installed path. Moving downloaded installers leaves these components
alone. If the guest is missing, you can still [compare the installed
files](omp-inventory.md#roll-back-or-update) and open a [saved report](reader.md).

## What was in Downloads

The December handoff used `~/Downloads/outputs` for copies of the saved-reader
installer, acceptance records, delivery plans and cost spreadsheets. The
daily `omp` command does not use that folder.

On the prepared Mac those files now live in `~/Documents/ScorchKit Archive`.
You can leave Downloads empty.
The **Saved reader packages** folder contains one compressed installer per
build, its checksums, publisher receipt and supporting evidence. The other
folders hold the plan and the cost and delivery records.

Each installer archive contains a `candidate/` directory. Extract it in a
private working copy of the package folder before checking the complete
`SHA256SUMS` file. Refer to the [signed reader guide](reader-install.md)
for publisher verification and recovery. Earlier handoff instructions
describe older command assignments.

The console uses a disposable dependency checkout under
`target/console-source`. Keep the trusted source bundle separately so
you can [prepare it again](../../apps/scorchkit-console/README.md#prepare-the-console-dependency)
after cleaning. The Docker review project does not require these files.

## Native OMP on this Mac

Start Docker, open your project folder, run `scorchkit-project up` and
start `omp`. Use `omp --continue` in that folder to resume a conversation.
The [project setup guide](../../integrations/project/template/.agents/skills/scorchkit-model-setup/SKILL.md)
covers provider selection. ScorchKit does not choose a provider for you.

This Mac uses a Keychain reference in the native OMP user profile.
When you send the first prompt in a session, macOS may ask for access
to the OMP Chat – Blackfrost item. If you initiated that request and
recognize the item, enter your Mac password only in the system dialog
if prompted and choose **Allow**. A fresh OMP process may ask again.
If the prompt times out, check which account you selected and retry
when you can respond. Keep passwords and API keys out of chat.

## What to keep

| Location | Purpose |
|---|---|
| `~/.local/share/scorchkit-inventory/` | Active and previous launchers, rollback record, installed build report, review history and installation log |
| `~/.local/share/scorchkit-reader/` | Signed reader, enrolled projects, original launcher and saved reports |
| `~/.local/share/omp-chat/omp` | Native OMP and the inventory runtime |
| `~/.omp/agent/` | Native model settings and private user sessions |
| `~/.local/share/scorchkit-project/` | Current release kit, prior kit and private backups on the prepared Mac |
| `~/.local/share/scorchkit-console/sources/` | Private source bundle for rebuilding the pinned optional console on the prepared Mac |
| `.scorchkit-stops/` and `.codex/hooks.json` | Private review checkpoints and local hook configuration |
| Named review directories under `target/` | Earlier evidence, acceptance results and historical builds used for comparisons |
| Guest database and `/var/lib/scorch-inventory/` | Review state, matching storage identity, objects and activity history. Protect both together. |

Avoid clearing all of `target/` or all ignored files in this checkout.
Both can include records that a rebuild cannot restore. Use the documented
[rollback procedure](omp-inventory.md#roll-back-or-update) to change commands.

The saved reader identifies an enrolled folder by its physical path, device
number and inode. After a reboot or remount, macOS can assign a different
device number to the same volume. If `scorchkit-reader status` reports no
enrollment, preserve the original `projects/` directory and check the mount
before [enrolling a new folder](reader.md#work-with-your-records). A new
enrollment starts a separate history.

## What can be regenerated

- **`integrations/defense/target/` and `integrations/project/runtime/target/`**
  contain local Cargo build outputs. Leave them out of commits. Keep any
  particular build you need for later comparison.
- **`target/debug/`** contains Rust build products. After builds and tests
  finish, you can remove this cache if you do not need that particular
  debug binary. The next build recreates it.
- **`default_*.profraw`** files contain LLVM coverage counters. An
  instrumented process can create the file before it has any counters to
  write. An empty file contains no measurements. Nonempty files can be
  useful if you are investigating coverage. Neither kind is a saved review.

Run one coverage job at a time per checkout. After `just coverage` or the
coverage step in `just validate`, the script moves new files named
`default_<number>_<number>_<number>.profraw` from the workspace root to a
private `coverage-profiles.*` folder under Cargo's target directory. It
accepts empty files or files with a recognized LLVM header. It skips
pre-existing names, directories and symbolic links. Other processes
should avoid creating matching files there during the run.

The command prints the destination when it saves files, even if coverage
fails. A checkout on a mounted Mac volume normally uses
`/tmp/scorchkit-target-$UID` for the validation build unless
`CARGO_TARGET_DIR` was supplied. A hard interruption or a direct compiler
invocation can still leave profiles in the checkout.

To inspect files left in the repository root after the run has stopped, use
`find . -maxdepth 1 -type f -name 'default_*.profraw' -print`.
Move only the profiles you no longer need to Trash.
