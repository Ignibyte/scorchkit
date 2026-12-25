# Review a release inventory in OMP

Use `omp-inventory` on Apple silicon to count entries in a committed
Cargo.lock and compare an optional build record. The Mac runs OMP 19.8.4.
The `scorchkit` Lima guest supplies the [managed inventory](managed-review.md)
and retains the lockfile. Only the inventory count is a formal result.
A reviewer opinion cannot approve a release.

For an existing report without a VM, open the [saved reader](reader.md).
For a local exercise with simulated replies, use the [synthetic panel](omp.md).

## Start a review

1. Check the [installation](#install-on-a-prepared-mac) and run
   `omp-inventory --check`. This verifies the OMP runtime and refreshes
   the guest observation. If the guest is unavailable, [compare the
   installed files](#roll-back-or-update) before changing anything.
2. Run `omp-inventory --status`. Check the checkout commit, lockfile,
   counts, build comparison, selected models and prior opinions. Status
   refreshes the observation and writes a local history entry. It makes
   no provider or Keychain request.
3. Run `omp-inventory --require-review` for a release question. At the
   prompt, check the recipient and account. Type `y` only to share the
   displayed material and your questions with Blackfrost. Press Enter to
   stay offline. For a local session without a prompt, use
   `omp-inventory --offline`. All these modes require the guest.
4. In a connected session, ask “Do the build and audit records support
   this release?” Use `/quit` to exit. Reopen the same case with the same
   options to [check the result](#read-status-and-resume).

| Task | Command |
|---|---|
| Ask a count question or inspect prior work | `omp-inventory` |
| Inspect the root lockfile without the installed build record | `omp-inventory --inventory-only --status` |
| Inspect the console lockfile and its separate history | `omp-inventory --inventory console --status` |
| Compare a specific report | `omp-inventory --build FILE --status` |
| Identify the installed Linux engine | `scorchkit --version` |
| Read the same status through the inventory shortcut | `scorchkit` |

These commands use the checkout recorded at installation, even when you
start in another folder. The [local files guide](local-files.md#what-to-keep)
lists the files and guest storage to preserve.

## Read status and resume

BUILD compares source identity. AUDIT checks who performed and recorded
the check. Each receives the same facts, its own instructions and a separate
assignment. Both use the manager's DeepSeek model by default. Select a
different AUDIT model with `--audit-model MODEL` and review the updated
recipient before sharing.

| Field in `--status` | Meaning |
|---|---|
| `review.roles` | State of BUILD and AUDIT for the current case and selected models |
| `review.outstanding` | Roles that still need a valid reply |
| `review.failures` | Saved reasons for unavailable roles, such as `http_503` or `output_limit`. Older failures may say `unknown`. |
| `review.opinions_complete` | Both opinions returned. They may disagree or need more context. |
| `opinions` | Saved opinions by role and model. An unavailable attempt has a null opinion. |
| `manager_failure` | Error from the latest manager request for this case and reviewer selection, if any |

If AUDIT failed after BUILD returned, reopen the same case and review
`review.outstanding`. After fresh consent, the manager can reuse BUILD
and request just AUDIT. The host saves evidence references and opinions.
Updated clients also keep private [review records](review-records.md)
including redacted prompts, manager answers and tool results. Review this
retention notice before sharing. Regenerate scripted approval values from
current status. Approvals from earlier versions do not cover retention.

A cutoff, conflicting completion IDs, a second choice or a repeated
finish leaves an answer unresolved. A final usage record may follow one
completed answer. Check the provider statement for charges after a failed
or interrupted request.

## Inputs and prior work

The default inventory is the root lockfile. A different commit, input,
build record or guest run can start a separate case. Repeat your input
and model options when reopening prior work.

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

Use `--require-review` whenever both reviewers are required. It applies
to every manager question in that session, regardless of language. The
host withholds the final answer if either opinion is missing. A scripted
question then exits with a nonzero status. Ordinary chat can answer counts
directly and recognizes some English release questions. It can miss
paraphrases.

### Blackfrost

Interactive consent covers the current case and models. The host checks
the facts again before sharing. It uses an operator-supplied
`BLACKFROST_API_KEY` when present. Otherwise, accepting the prompt allows
the host to request the **OMP Chat – Blackfrost** Keychain item. The
saved reader uses a separate credential.

For a scripted question, first inspect `omp-inventory --status`. After
confirming the facts and models, replace `APPROVAL` with the exact
`approval.blackfrost` value. Repeat the same input and model options.
Scripted use requires the operator's secret manager to supply the key
and never opens a Keychain prompt.

```sh
omp-inventory --share APPROVAL --require-review \
  --ask "Do the build and audit records support this release?"
```

The manager and reviewers share an allowance of 20 requests per
invocation. Use `--request-limit N` to lower it. Delegation and the final
answer can take several requests. The terminal displays usage. Each new
invocation starts a fresh allowance, so track cumulative use separately.

### Independent reading

Exit OMP and run `omp-inventory --codex` to review the separate summary
and recipient. For scripts, use `--codex --share APPROVAL` with
`approval.codex`. This requires a configured Codex account. The host
sends the projected facts and a fixed question to an ephemeral session.
It requests Daybreak Blue but cannot attest to backend selection.
Codex receives no OMP transcripts. The Blackfrost manager receives no
Codex reading. Reopen `--status` to see the attributed result.

## Install on a prepared Mac

Use the trusted checkout, a private home, `~/.local/bin` on PATH before
other commands of the same name, `~/.local/bin/limactl`, the pinned OMP
runtime at `~/.local/share/omp-chat/omp` and the
[Linux service](#installed-linux-service). If the guest exists but is
stopped, start it with `limactl start scorchkit`. Close open reviews.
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
client, recorder, instructions and extension, saves the previous links privately,
and selects the new commands. It leaves the signed reader package and
shell startup files alone. Test `omp-inventory --check` and `scorchkit --version` in
a fresh login. Trust the local account and checkout independently.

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

## Roll back or update

From the trusted checkout, compare the installed inventory commands before
changing links. Use the same build option as activation. The prepared Mac
uses the installed build record.

```sh
python3 -I integrations/inventory/stage.py --verify-installed --installed-build
```

This compares the inventory command pair, launcher, source path, build
selection and all five packaged files. It works with native `omp` selected.
It never runs the installed commands, starts a VM or changes links. For
an installation without a default build record, omit `--installed-build`.

If the comparison fails, check the build option, checkout and links.

### Check a replacement before rollback

Stage the replacement separately and check the guest and runtime.
Keep the current installation if either check fails. If the `scorchkit`
guest is missing, restore its service, database and matching storage
before activation. Omit `--installed-build` for an inventory-only installation.

```sh
candidate=$(python3 -I integrations/inventory/stage.py --installed-build) &&
  "$candidate/scorchkit" --version &&
  "$candidate/omp" --check
```

### Restore the previous links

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
again with the same build option, repeat the comparison and reselect native
OMP if you used it previously. For a shell-only trial, run
`candidate=$(python3 -I integrations/inventory/stage.py)`, then
`export PATH="$candidate:$PATH"` in that shell.

## Installed Linux service

The inventory client requires a Lima instance named `scorchkit`. Its root-owned
`/opt/scorch-inventory/guest.py` and ScorchKit 3.0.0 run under the dedicated
non-login account `scorch_inventory`. PostgreSQL 16 uses a database and a
non-administrator owner of that same name via local peer authentication.
The Mac invokes the inventory client and engine version check through Lima.
The guest development database and source tree are separate.
When updating the guest, install the matching reviewed
`integrations/inventory/observability.py` beside `guest.py` under the same
root ownership. Keep local review records private on the guest. Older guest
responses can still supply inventory facts. Missing v2 receipts prevent a
complete review score.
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

On Apple silicon, the offline replay needs Python 3.9 or newer (with
pip's bundled TOML reader on Python versions before 3.11), tmux,
sandbox-exec, a trusted Git checkout and the pinned OMP 19.8.4 runtime.
Run it from the repository root.

```sh
python3 -I integrations/inventory/test_provider.py "$HOME/.local/share/omp-chat/omp"
```

The replay uses a disposable home, the real OMP terminal and simulated
guest and Blackfrost replies. It checks installed files, stream completion,
missing opinions, interruption, recovery and request limits. Mac CI and
delivery gate 23 run this replay without an actual VM or provider account.

For the separate check with a configured inventory VM and signed reader,
run the following from the same checkout.

```sh
python3 -I integrations/inventory/test.py
```

This test uses the existing Lima transport and a new private history.
It checks both inputs, offline startup, consent decline, build metadata,
stale approvals, modified stages, the existing reader, missing prerequisites,
installation conflicts, rollback and reinstall. It needs no provider account.
Repeat the [live checks](../planning/intake/INTAKE-omp-review-recovery.md)
separately with operator-approved records and a request allowance.

## Observed on 20 December 2026

This record describes the original trial. Use `--check` to verify the current installation.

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
