# Check the review host

In the [OMP session](omp.md), run `/scorch doctor` to verify the package and six role files. The separate checks below apply to hosts that expose MCP catalogs.

Use an MCP-enabled ScorchKit build. `review-host` checks a list of proposed
steps against the reviewed release, observed files and supplied tool catalogs.
It reads a JSON document from standard input. It never opens the listed
paths, connects to a server, invokes a tool or approves an action.

## Pin the release

On the reviewer's trusted build, run the following command. Review the
file hashes and allowed operations with the actual release. Retain
`manifest_id` separately from the host being tested.

```sh
scorchkit review-host --manifest
```

The ID covers the 23 release files, workflow mappings, current general and
managed catalogs, and retired names. Six packaged skills and their UI files
live under [the plugin](../../plugins/scorchkit). Eight host skills live under
[repository skills](../../.agents/skills). The two sets have different jobs.
An older binary may contain an earlier skill even when its name still matches.
An inventory can be fabricated. Authenticate the build and observation source
independently, and verify the effective host configuration and hook trust
on the machine that will use it.

## Measure a disposable copy

Set `PIN` to the approved ID. On a stationary private copy of both release
trees, start at the root containing `.agents` and `plugins`. Check the
parent directories and use a trusted host to confirm these are the files it
discovers. Use trusted binaries on the search path. This small example measures those two trees only. It checks the
SESSION assignment step without contacting MCP.

```sh
set -eu
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/scorchkit-host.XXXXXXXX")
python3 -I - > "$work/host.json" <<'PY'
import hashlib, json, os, stat
from pathlib import Path

budget = iter(range(128))
def observe(path):
    if next(budget, None) is None or len(path.parts) > 12:
        raise SystemExit("Unexpected tree size")
    mode = path.lstat().st_mode
    if stat.S_ISDIR(mode):
        with os.scandir(path) as entries:
            for entry in entries:
                yield from observe(Path(entry.path))
    elif stat.S_ISREG(mode) and path.stat().st_size <= 1024 * 1024:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        yield {"path": path.as_posix(), "sha256": digest}
    else:
        raise SystemExit("Review unexpected entries before continuing")

files = []
for parent, directory in ((".agents", "skills"), ("plugins", "scorchkit")):
    if not stat.S_ISDIR(Path(parent).lstat().st_mode):
        raise SystemExit("Unexpected parent")
    for row in observe(Path(parent, directory)):
        if len(files) == 64:
            raise SystemExit("Unexpected file count")
        files.append(row)
files.sort(key=lambda row: row["path"])
print(json.dumps({"schema": "scorchkit.host-inventory/v1", "files": files,
    "steps": [{"workflow": "scorchkit-review-session", "transport": "host",
               "operation": "SESSION"}]}))
PY
scorchkit review-host --expect-manifest "$PIN" < "$work/host.json"
```

Expect `compatible: true` and `host_step_only`. Both catalogs are
`not_supplied`. Host steps only confirm a mapping. They cannot establish a
reviewer's identity, access to a provider or the result of a control.

## Check a catalog read

Use an authorized local session to collect every page of `tools/list`.
Retain the ordered replies privately and write the tool names as one
JSON array in `$work/general-names.json`. Preserve duplicates. Set
`complete` to true only after the final page was observed. Never populate
observed names or file digests from the expected manifest.

```sh
jq --slurpfile names "$work/general-names.json" '
  .general_stdio = {complete: true, tools: $names[0]} |
  .steps = [{workflow: "plan-security-engagement", transport: "general_stdio",
             operation: "list_modules"}]
' "$work/host.json" > "$work/read.json"
scorchkit review-host --expect-manifest "$PIN" < "$work/read.json"
```

The current 22 names yield `matched` and `published_read`. Use a separate
`managed_stdio` observation and the `managed-review` workflow for
[managed inventory](managed-review.md). That dedicated session publishes
`review_catalog` and `review_step`. The latter changes state and needs
its own authority. Never combine the two inventories. The packaged
workflows use general stdio. HTTP is outside this package check.

## Interpret a stop

- On success, check the raw input digest, expected ID, per-step result
  and the catalog for each requested transport. The complete report
  always has `authorization_granted: false` and `dispatched: false`.
- A blocked step returns a report and a nonzero exit. Follow its
  [responsible boundary](../architecture/host-readiness.md) and keep
  the step's index with the private request. All later steps report
  `previous_stop`. Keep the original scope and stop at the first gap.
- A bad pin, duplicate entry, invalid schema, unexpected field or oversized
  request fails without a report. Use named objects for records and strings
  for transports. Allow at most 64 KiB of JSON, 64 file
  rows, 64 unique tools per catalog and 1–64 steps. Include only relative
  release paths and SHA-256 values in file rows. Keep client claims,
  taxonomy labels, arguments, secrets and environment values out of the input.
- Restore a reviewed release before issuing or replaying an assignment.
  A changed role needs a new assignment. Check [specialist handoffs](specialist-review.md)
  and the [trusted callback](control-reviews.md#connect-host-stop-events)
  separately. Keep private inputs and reports under the local retention policy.
