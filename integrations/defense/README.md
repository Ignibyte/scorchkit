# Local defense checks with ScorchKit

ScorchKit Defense checks a software inventory you select. It counts packages, identifies
missing version and fingerprint declarations, and compares a saved report to a fresh
measurement. You can ask Codex to do the work in a dedicated example project, or use the
same checks from a terminal without a model. It works independently of OMP, tmux, the
project database and the retired inventory VM.

The host command is `scorchkit-defense`. The current Kali image starts
`scorchkit-worker` for an application inventory. Its old image command
`scorchkit-defense` remains a link to the same worker.

## Try the example

After local installation, open the example folder and run Codex there. Review its
`.codex/config.toml` and `AGENTS.md` before trusting the project. The configuration
names the installed command, fictional inventory and saved comparison report. No
server is added to your global profile.

```sh
cd ~/Projects/ScorchKit-Defense
codex
```

Ask “Run the local inventory scan, explain the missing metadata, and verify the saved
report. Include the citation. Tell me if any check could not run.”

For the supplied sample you should see two entries, two missing versions, two missing
fingerprint declarations and a matching report. A matching report means the same bytes
produced the same answer. The missing information still matters. An agent’s commentary
is separate from the measurements.

To run locally without a provider, use the installed command in the same folder.

```sh
scorchkit-defense review inventory.json --format cyclone_dx
scorchkit-defense verify inventory.json --format cyclone_dx --report report.json
```

## Check your own file

Select an ordinary local file of at most 1 MiB. Use a new report name for each saved
comparison. Commands emit results on standard output and short audit events on standard
error. Keep reports, input files and any captured events private.

```sh
scorchkit-defense scan Cargo.lock --format cargo_lock --save first-report.json
scorchkit-defense verify Cargo.lock --format cargo_lock --report first-report.json
```

| Format | Entries counted | Version field | Fingerprint metadata |
|---|---|---|---|
| `cargo_lock` | Cargo.lock package entries | version | checksum |
| `npm_lock` | Installed paths in package-lock v2 or v3 | version | integrity |
| `cyclone_dx` | Top-level components in CycloneDX JSON 1.3 through 1.7 | version | hash algorithm and content |
| `spdx` | Distinct package IDs in SPDX JSON 2.2 or 2.3 | versionInfo | checksum algorithm and value |

The checker reuses the project’s [counting rules](../project/template/docs/reference/inputs.md)
and inventory citation. It requires unambiguous field names. Empty text, NONE and
NOASSERTION are treated as missing. Local Cargo packages and npm links can legitimately
lack metadata. The labels `empty`, `incomplete` and `fields_present` describe field
coverage only. No package is downloaded. The checker cannot validate the claimed hashes,
authenticate a build, discover vulnerabilities or decide whether software is safe to ship.

The report includes the input fingerprint and citation. Verification repeats the scan
and compares the complete saved JSON bytes, including the final newline. An edited report
or even a harmless change in the original file’s spacing produces a mismatch. Keep a
separate trusted copy when provenance matters.

## How a review runs

1. You select one file and optionally a saved report. The launcher reads each once.
2. Each measurement starts a temporary headless Kali Linux container using the image ID
   selected during installation. It receives the inventory on standard input. It has
   no network, host mounts, Docker socket, model account or arbitrary command field.
3. The fixed Rust program counts entries and declarations. The launcher checks the
   input fingerprint, count bounds and citation before producing a review. Only
   aggregate measurements leave the checker. The original file remains on the host.
4. A local MCP client can request these same actions. The example uses the Codex
   project configuration. Each new session takes a fresh snapshot of its selected
   files. Restart after changing either file.

| MCP tool | Result |
|---|---|
| `inventory_scan` | Aggregate evidence, including the citation |
| `inventory_review` | The evidence plus a deterministic assessment of missing fields |
| `report_verify` | A match or an explicit mismatch, available only when a report was selected |

A tool accepts no file or command arguments. The launcher distinguishes an unavailable
check from an invalid input or a changed report. Run `scorchkit-defense mcp FILE --format FORMAT`
as a local stdio server, adding `--report REPORT` to enable comparison. These operations
are independent of core’s general MCP service. They grant no access to the core tool
registry or OMP.

The checker itself never contacts a provider. A separately chosen chat client may
send tool results and other context to its own provider and may have other file or
shell tools. Review its access separately. Use only approved information. For a
separate Daybreak reading, share only an approved summary through an authorized
account, retain the response as commentary, and record a missing reading if unavailable.
No Daybreak account or model is selected automatically.

## Build and install locally

This is a separate developer build. The signed 1.2 project release remains unchanged.
Use a trusted checkout with a local Docker Unix socket, Docker BuildKit and Python
3.9 or newer at /usr/bin/python3 on macOS or Linux. The build retrieves pinned base
images and locked dependencies. Runtime checks are offline. From the repository root,
build a local image and test it before installing anything in the account.

```sh
work=$(mktemp -d)
docker build --iidfile "$work/image" -f integrations/defense/Dockerfile .
image=$(cat "$work/image")
python3 -I integrations/defense/test.py "$image"
python3 -I integrations/defense/test_codex.py "$image"
python3 -I integrations/defense/install.py "$image"
python3 -I integrations/defense/example.py "$HOME/Projects/ScorchKit-Defense"
```

The second test requires Codex CLI. It uses an isolated home and a fictional project,
requests local tool calls through the Codex app server and starts no model turn. The
installer binds the launcher's Docker executable and image ID. Only use an ID produced
by your trusted build. Keep that image locally and include `~/.local/bin` on PATH.
If the image is removed, restore the matching local image or retest a new build.
The installer refuses a different existing launcher. To replace it, move the prior
command to a private backup and keep its image until rollback is no longer needed.
The example generator requires a new folder. It never edits an existing project.
