# Project component qualification

The local 1.3.19 candidate targets native Linux ARM64 Docker. It is
unpublished. The signed installation channel remains 1.2.0. An archive
digest identifies a build. The disposable local build key does not
establish a publisher identity.

## Identifying this build

| Artifact | SHA-256 |
|---|---|
| `scorchkit-project-1.3.19.tar.gz` | `29d63f72562a7ee774783a5cd7de397094a1bc7023a787e7538b89f210455db1` |
| Installed `scorchkit-project` | `2821f9b190a496693338b0838ad29cee62167edf72b0f52904e57384d878498b` |
| Runtime image | `1600ea54792b660e3e05f3453cc9c5876e97fa12967f23f65420a2600a98c387` |
| Worker image | `b482cbab5aed9fcf36bbcdc7f6c42258397751312af4d057f3f81f0a5c853f98` |

Check the archive against an independently retained digest. The
[offline guide](../../integrations/project/README.md) covers extraction
and installation. Compare `components.launcher.version` in the
[doctor response](../../integrations/project/README.md#read-the-component-report)
with the kit version. The runtime package has its own version.
Image IDs in the response include the `sha256:` prefix.

## What changed

| Step | Observable behavior | Public check |
|---|---|---|
| A01 | The host dispatches a job after service authorization. A submitted receipt survives restart. | [README example](../../README.md#try-the-local-candidate-without-a-model) and [component diagram](../architecture/project-runtime.md) |
| A02 | The runtime and worker images each have one project binary and a compatibility link. Earlier measurements retain the original image ID. | `kit.py`, `worker.py` and `worker_upgrade.py` |
| A03 | The launcher verifies two services and two job images. Detection alone gives a client no authority. | `kit.py` checks health, storage, stopped services and a present client without starting it. |
| A04 | The project explains manager, specialist and closer duties. Saved opinions retain their original identities. | `kit.py` verifies managed digests and preserved edits. `managed.py` exercises granted and denied actions. |
| A05 | Fresh installation and upgrades preserve evidence. The earlier launcher remains usable by other projects. | `distribution.py`, `kit.py`, `footprint.py`, `worker_upgrade.py` and the project restart checks below. |

## Results on 22 December 2026

All 23 programs below passed with the extracted candidate. The
application inventory returned the same two-package measurement and
citation before and after the worker rename. The worker package
inventory counted 80 packages. The disposable 1.2.0 project preserved
its original records and operator files through rollback and return.
The 1.3.16 project retained public receipts and a private managed proof.
A pending attempt could not complete under a different image. The
post-upgrade brief still identified the original producer.

The CLI and local client rehearsals each retained one protected receipt
and three open questions. Codex performed tool calls without a model
turn. OMP used a scripted local responder. Claude Code initialized a
connection. The adapter exercise does not establish native Claude tool
execution. No live provider, external review, native AMD64 build or
publication was part of this qualification.

For the selected existing lab, the installer staged the candidate and
retained the shared 1.2.0 command. The stopped database and project files
were backed up and checked before upgrade. After restarting, doctor
reported both services healthy on the original volume and both job
images verified. The example report matched the existing citation and
expected text. The entire inventory history, operator files and other
projects' running services matched the pre-upgrade checks. The lab had
no declared release. It retained that state and no new worker attempt
was recorded there.

## Reproduce in disposable projects

Use the test prerequisites in the [earlier acceptance matrix](BLUE-ACCEPTANCE.md#reproduction)
with the current test sources. Set `kit` and `previous` to the extracted
1.3.19 and 1.3.16 directories and `original` to the retained 1.2.0
executable. Use the same local engine for each command.

```sh
set -eu
suite=integrations/project/tests
payload="$kit/linux-arm64"
python3 -Bu "$suite/distribution.py" "$kit" --full
python3 -Bu "$suite/kit.py" "$payload" "$original"
python3 -Bu "$suite/footprint.py" "$payload" "$original"
python3 -Bu "$suite/worker_upgrade.py" "$payload" "$previous/linux-arm64"
for name in capabilities worker ledger managed managed_hosts manager build sbom provenance reports configuration certificates controls panel recheck status blue_hosts blue_acceptance
do
    python3 -Bu "$suite/$name.py" "$payload"
done
python3 -Bu integrations/defense/test.py "$(cat integrations/project/runtime/src/worker.id)"
```

A 1.3.16 runtime cannot interpret new worker receipts. Rehearse rollback
before creating new evidence. Keep the current volume and matched
pre-upgrade files and cold backup. Never rewrite a receipt or change
its recorded producer to make an older launcher accept it.

## Upgrade one existing project

This path requires an existing installer-managed link at
`~/.local/bin/scorchkit-project` pointing to the previous kit in
`~/.local/share/scorchkit-project/releases/`. Confirm that it resolves
to the shared launcher you intend to retain. Stop if the link is absent
or unrelated. A first installation activates automatically even if a
different command is already on PATH.

1. Save the resolved previous executable path and version. Verify the new
   archive and run `/usr/bin/python3 -I install.py` from the extracted
   directory without `--activate`. Require the **staged** result. Verify
   the staged executable digest and check that the shared link is unchanged.
2. In the selected project, preserve the complete folder, identity and
   operator files. Use the previous executable's full path for `history`,
   `backup` when records exist, and `down`. Make and verify a private
   cold copy of the stopped records volume and project files. Keep the
   original folder at its absolute path. Leave all other projects running.
3. Use the staged executable's full path for `preflight`, `upgrade`, `up`,
   `doctor` and `history` in that order. Stop on a mismatch. Skip the
   global activation step in the [general upgrade guide](../../integrations/project/README.md#upgrade-and-rollback).
4. When rehearsing a return before new work, use the staged executable's
   `down`, then the previous executable's `rollback`, `up` and `history`
   by full path. Verify the original history and operator files. To return
   to the candidate, stop with the previous launcher and repeat step 3.

A private project can use a local `./scorchkit-project` link to the
versioned launcher. Keep it out of source control. A bare command
continues to select the shared installation. Always check the selected
version before starting or stopping a project. After a rollback, use
the previous executable by full path until the link matches the project.

Verify original history, identity, managed files and operator edits.
Where the example module still matches the shipped fixture, run
`./scorchkit-project test-report example-report`. Confirm the returned
citation and expected output, restart using the same launcher and
compare history again. Leave the services up. Keep fictional assignments
in disposable projects so an existing project gains no artificial
release, approvals or evidence.
