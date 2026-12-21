# Review a release inventory in OMP

On the prepared Apple silicon Mac, type `omp-inventory` in a new terminal. The host
opens the ScorchKit checkout recorded at installation, even if you start in
another folder. It gets a fresh [managed inventory](managed-review.md) from
the Linux guest and shows the source, counts, earlier opinions and recipient.

- Type `y` to connect to Blackfrost for this session. Check the account named
  in the prompt. macOS may ask to use the **OMP Chat – Blackfrost** Keychain
  item. The key stays with the local host.
- Press Enter to open OMP offline. For a local check without a prompt, use
  `omp-inventory --offline`. To see the actual record and all saved opinions, use
  `omp-inventory --status`.
- Ask “What does this release inventory establish?” or “Where did we leave
  off?” Use `/quit` to exit. Opening the same case again restores the
  evidence and role outcomes. No conversation transcript is required.
- For independent review, exit OMP, run `omp-inventory --codex` and confirm that
  separate summary. Blackfrost and Codex receive separate requests.

| Command | Result |
|---|---|
| `omp-inventory` | Native OMP 19.8.4 with the DeepSeek manager, assigned skills and review hooks |
| `omp-inventory --check` | Local OMP integrity check and guest inventory identity |
| `scorchkit --version` | Version returned by the installed Linux engine |
| `scorchkit` | Local inventory status, equivalent to `omp-inventory --status` |
| `omp-inventory --inventory-only` | Root inventory without a build report |
| `omp-inventory --inventory console` | Console lockfile, with its own case history |
| `scorchkit-reader status` | Existing [saved report](reader.md) in an enrolled folder, when the reader is installed |

This installation is for inventory and build review. The Mac command
`scorchkit` provides guest identification and status. The guest owns the
engine, retained lockfiles and database. OMP runs on the Mac.
See [local files and cleanup](local-files.md) for the saved reader packages,
private review history and disposable build products.

## Select native OMP on a prepared Mac

The [project kit](../../integrations/project/README.md) uses ordinary
`omp` from the chosen folder. First verify a new project with native
OMP. With the inventory installation still active and reviews closed,
the maintainer can run `python3 -I integrations/inventory/install.py native`
from the original checkout. This switches only the existing `omp` link
to the verified 19.8.4 executable. The user keeps `omp-inventory`,
`scorchkit` and `scorchkit-reader`. Native OMP manages its own account,
model and session history. The inventory launcher's optional Keychain
access applies only to that launcher.

## Install on a prepared Mac

Use the trusted checkout, a private home, `~/.local/bin` on PATH before
other commands of the same name, `~/.local/bin/limactl`, the pinned OMP
runtime at `~/.local/share/omp-chat/omp` and the Linux setup below. Start
the guest with `limactl start scorchkit` if stopped. Close open reviews.
From the checkout, run the installer once.

```sh
python3 -I integrations/inventory/install.py activate
```

To include a previously produced local report on every root review, add
`--installed-build` to activation. It reads the existing
`~/.local/share/scorchkit-inventory/installed-build.json`. This option was
used for the local rollout. If that file is unavailable, use
`--inventory-only` or supply another report with `--build FILE`.
The comparison never certifies a build.

The installer checks the guest and runtime, stages pinned copies of the
client, instructions and extension, saves the previous links privately,
and selects the new commands. It leaves the signed reader package and
shell startup files alone. Test `omp-inventory --check` and `scorchkit --version` in
a fresh login. Trust the local account and checkout independently.

## Roll back or update

Close open reviews. If native OMP is selected, first run
`python3 -I integrations/inventory/install.py inventory` to reselect the
legacy launcher. From the checkout run the following before replacing
this installation or using the saved reader's installer.

```sh
python3 -I integrations/inventory/install.py rollback
```

Rollback restores the recorded command links and keeps both histories.
A conflicting command or missing prior executable stops the switch.
Resolve the conflict before repeating rollback. After updating, activate
again with the same build option. For a shell-only trial instead, run
`candidate=$(python3 -I integrations/inventory/stage.py)`, then
`export PATH="$candidate:$PATH"` in that shell.

## Inputs and prior work

Opening the review or requesting status refreshes the observation, retains
the selected input on the guest and records a Mac history entry. The
default inventory is the root lockfile. Repeat any input and model options
when reopening a different case.

- The root and console choices read their respective committed Cargo.lock
  files. A changed local copy must be reconciled before review.
- The Linux guest receives that lockfile. ScorchKit counts entries and an
  independent TOML reader counts distinct names. The guest checks both
  entry tallies against the same bytes. It retrieves the accepted revision
  again after the review. Equal bytes can reuse the same count across commits.
  The Mac binds interpretations to the selected commit and report.
- To compare a local build record, append `--build FILE` to the status and
  review commands. Use a JSON object with a boolean `verified` and an optional
  lowercase 40-character Git `source`. Only the digest, reported revision,
  reported check and comparison enter the summary. An issuer, signature and
  audit trail require separate proof. This comparison never authorizes release.

## Sharing and attribution

The interactive prompt binds approval to the current case and recipient.
For Blackfrost it also binds the selected models. A fresh check after the
prompt rejects changed facts. The interactive host prefers an operator-supplied
`BLACKFROST_API_KEY` when present. Otherwise a yes at the Blackfrost prompt
authorizes a local Keychain request for that session. Declining the prompt
or opening `--status` makes no provider or Keychain request. The saved
reader's own credential is separate.

For a scripted review, use `omp-inventory --status` first. Check the approved material,
then use `--share APPROVAL` with the exact recipient value from
`approval.blackfrost` or `approval.codex`. Repeat all input and model
options. A scripted Blackfrost request needs the key from the operator's
secret manager. No Keychain prompt is opened in that mode.
Use `--request-limit N` to set a smaller allowance for a session. The default
is 20. A manager turn can require several requests for delegation and the
final answer. Count usage across invocations separately.

Ask “What does this inventory establish?” and “Do the build and audit
records support this release?” OMP receives the manager instructions and
the summary automatically. Its inventory tool can obtain two separate
readings. BUILD compares source identity. AUDIT flags missing attribution.
Each reviewer gets the same source facts, its own skill and an assignment.
A different approved reviewer can be selected with `--audit-model MODEL`.
Its availability has to be established by an actual reply.

An interrupted assignment stays open. Reopen the same input and ask what
remains. A parent turn ending or a process exiting cannot supply a missing
answer. The history stores evidence references and reviewer opinions. Chat
transcripts and the manager’s free-text answers are discarded. The manager starts
from current facts and earlier role outcomes. A provider failure may consume credits. Check the provider
statement for charges.

An independent `omp-inventory --codex` reading sends the projection and a fixed review
question to a separate ephemeral Codex session. The client requests Daybreak
Blue. It cannot attest to backend selection. The command requires a configured
Codex account. OMP reviews work independently. Reopen `omp-inventory --status` to see
the attributed opinions. Codex receives no OMP transcripts and the Blackfrost
manager does not receive the Codex reading.

## Observed on 20 December 2026

Two fresh OMP 19.8.4 terminals on the prepared Mac used DeepSeek through
Blackfrost. The Linux guest supplied revision 5 for each lockfile at
`83e41b4707ae3ac7098d053cf28e6194e668cdb5`. Both replies matched the
independent tallies and full citations.

| Input | Entries | Distinct names | ScorchKit citation |
|---|---:|---:|---|
| Root | 606 | 563 | `9c4bcfdc6d557326aa20fbf298c4800634399b5a0aee012b292ac249a5363c02` |
| Console | 324 | 313 | `559bd7e44eac9eb4ae7933fe1e98af3c79af4bff5bca24e31a27137841320077` |

The build record reported commit `9f9a491`. BUILD disputed the link to
the inventory. AUDIT found no established issuer or event history. An
independent Codex session reached the same conclusion. Daybreak Blue was
requested. Its backend could not be confirmed.

The manager assigned both DeepSeek reviewers on the console case. On the
root case, BUILD returned before an interrupted AUDIT assignment. After a
restart, DeepSeek reused BUILD and obtained only the missing AUDIT opinion.
A separate AUDIT reading with `--audit-model Muse-Glimmer-1.5-30B-Derisked`
also returned. The manager identified both models on reopening. One earlier
summary confused the report digest with a commit. After the field labels
were clarified, both subsequent comparisons matched the original commits.
Check model summaries against `--status` before relying on them.

The rollout tested a new empty home under the same macOS user with the real
guest. No separate macOS login was tested. The empty home inherited no
opinions and had no Blackfrost credential. The prepared home completed
live reviews. Activating, rolling back and reactivating preserved the
enrolled reader output and the inventory record. A new inventory-only case
produced separate BUILD and AUDIT opinions identifying the missing build.
Reopening the original case recovered the earlier source comparison.

## Installed Linux service

The local Lima instance is named `scorchkit`. Its root-owned
`/opt/scorch-inventory/guest.py` and ScorchKit 3.0.0 run under the dedicated
non-login account `scorch_inventory`. PostgreSQL 16 uses a database and a
non-administrator owner of that same name via local peer authentication.
The Mac invokes the inventory client and engine version check through Lima. The existing guest development database and source tree are separate.
The engine binary used in the initial trial has SHA-256
`218772917bb58fce6be88716ffcada5fc818644b729ad40b25b69e9c2eb2c2d9`.
The guest checkout predates the Mac revision. The inventory parser source
matched on both machines. Repeat the checks after any deployment change.

The guest stores its private cell, encryption material and activity log under
`/var/lib/scorch-inventory`. Protect that directory and its matching database
together. Retained objects have a 90-day policy. Loss of either store or
expired input can make a review unavailable. On the Mac, protect
`~/.local/share/scorchkit-inventory` as private evidence. Stopping the VM
does not erase either history.

## Repeat the local checks

```sh
python3 -I integrations/inventory/test.py
```

This exercises two inputs, offline startup, consent decline, build metadata,
stale approvals, modified stages, the existing reader, missing prerequisites,
installation conflicts, rollback and reinstall. The temporary home uses
the existing Lima transport and a new private history. The checks use no
provider account. Repeat the [live checks](../planning/intake/INTAKE-omp-review-recovery.md)
separately with operator-approved records and a request allowance.
