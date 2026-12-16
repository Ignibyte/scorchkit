# Review a retained inventory

A managed review answers one narrow question about an immutable input. It counts
Cargo or npm lockfile entries, or records from a supplied CycloneDX or SPDX inventory.
The result includes the exact input digest, completion criterion, decisions, denials,
citations and gaps. An inventory count alone makes no claim about product security.

## Try the local fixture

In the [Linux development guest](development.md#run-checks-in-the-scorchkit-linux-vm),
use the migrated disposable database profile. The fixture creates two additional
temporary databases and private object directories and cleans them up after the run.

```sh
limactl shell --workdir=/ scorchkit -- scorchkit-build \
  env 'DATABASE_URL=postgresql:///scorchkit_test?host=/var/run/postgresql' \
  cargo test --locked --all-features --test team_service \
  managed_investigation
```

The [sample timeline](../../tests/fixtures/console/review.html) is a self-contained
HTML export. The integration check substitutes stable clock values and disposable
identifiers before comparing the generated page with this fixture.

## Prepare a review

1. Build with `team,mcp`. Configure one [team cell](../architecture/config.md#authenticated-team-profile)
   with a dedicated project, local PostgreSQL and private encrypted object root. Keep
   the service behind its trusted same-host TLS proxy. Use an operator binding for
   edits and a reader for viewing. Keep credentials in the service environment.
2. Grant `local-state` with `passive` for retrieval and `active-safe` for changes on
   the exact canonical object root. A Cargo or npm inventory also requires `code-scan`
   with `passive` there. The review cannot visit paths supplied by a client.
3. Retain the prepared input through the authenticated team object service. Use
   `PUT /v1/team/objects/report` with `application/octet-stream` and keep the returned
   `objectId`. Inputs must fit the cell budgets and the review limit of 1 MiB.
   The object ID is the lowercase SHA-256 of the exact bytes.
4. Choose one owner for the cell lease. The team API and the local review command
   each open the same authenticated service. Stop one before starting the other.
   For the local command, supply a configured bearer through
   `SCORCHKIT_TEAM_REVIEW_TOKEN` in the trusted launcher. Never put that value in
   prompts, arguments, browser code or a checked-in file.

## Let an agent conduct the review

Launch this as a dedicated stdio MCP server, with the name and input digest selected
by the trusted host. The example uses the shell variable `INPUT_ID` for the public digest.

```sh
scorchkit --config team.toml review release-inventory --managed "$INPUT_ID" --module cargo_lock
```

The optional `--module` flag pins one module on open and resume. Use it with the
[isolated Linux client](isolated-review.md), which requires a single pinned module
and also separates the client from the broker at the operating system boundary.
Without a pin, the first accepted open selects the permanent module for the name.

The managed router exposes only `review_catalog` and `review_step`. It never starts an
external program. Give the client access only to this stream. Keep the database, key
ring, environment, shell, object directory and ordinary ScorchKit tools outside the
client's environment. This process constrains the protocol surface. A client with an
independent shell or storage credentials needs a separate host isolation boundary.

Ask the client to count the entries at the bound revision, record the citation and
explain any gaps. Use `review_catalog` to read the name, digest, module guidance and
available grants. The catalog checks fixed executable names using the local resolver.
It does not invoke version commands or trust instructions embedded in an artifact.

| Module | Input | Result |
|---|---|---|
| `cargo_lock` | Retained lockfile with version 1–4 and nonempty package entries | A count of the observed entries, including different versions of the same package |
| `npm_lock` | Retained package-lock.json v2 or v3 with a packages map and root record | A count of node_modules installation paths including nested, scoped and linked entries. Excludes the root and workspace definitions. |
| `cyclone_dx` | Supplied CycloneDX JSON 1.3–1.7 with a components array | A top-level count, including an explicit empty list. |
| `spdx` | Supplied SPDX JSON 2.2 or 2.3 with the document ID and packages array | A count of package rows with distinct package IDs. An explicit empty list counts as zero. |

Paths and links in inventories are data. The readers never follow them. Keep
counts from different files separate. Repeated package versions in different
locations can contribute more than once. Syft and Trivy are import hints for
existing JSON exports. These readers check fields needed for the count and
do not perform full schema validation or infer that a tool ran.

Send each document as the `request_json` string in `review_step`. The same documents are
accepted as JSON by the authenticated `POST /v1/team/reviews` endpoint.

```json
{"name":"release-inventory","action":{"kind":"show"}}
```

Check `available` and `pinned_module`. Use the catalog's matching `open` example for a new name. Set `objective` to the human question,
`artifact` to the input ID, and `module` to one exact supported identifier. The human
question is context. The ledger can prove only the declared inventory criterion.
Supply the returned `review.run.task.run_id` as `run_id` and the current `revision`
on every following edit. Review names use 1–63 lowercase letters, digits, hyphens
or underscores and must start with a letter or digit.

| Step | Fields inside the action | Result |
|---|---|---|
| `select` | `module` | Select the one eligible module. |
| `collect` | `revision` containing the **input digest** | Obtain the observed count and `review.citation` or a recorded gap. The outer revision is still the numeric parent. |
| `gap` | `reason` | Mark selected work unavailable. |
| `evaluate` | `assessment` and the exact `citation`, absent for a gap | Store interpretation separately from observations. |
| `detour` | `reason` | Return to selection within the same purpose. |
| `follow_up` | `reason` | Request separate work. Open a distinct run with `linked_run` and its own authorized input. |
| `close` | `reason` and one of the listed `close_outcomes` | Finish as achieved, unmet or interrupted. A missing count cannot satisfy the criterion. |
| `reopen` | `reason`, `finding`, `scan`, `observation`, `identity` | Reopen a proven question with fresh evidence verified against the owning cell and exact observation. |

Follow `eligible` after every response. A stale parent conflicts. Reread before
deciding how to proceed. After a lost reply, retry the **same** edit and parent with
a new transport request ID. The service returns the original committed revision.
A denied step leaves the accepted revision unchanged. The latest view includes
denials since the last decision. A pinned view ends at the selected commit.

## Read or export

```sh
scorchkit --config team.toml review release-inventory
scorchkit --config team.toml review release-inventory --revision 5 --output json
scorchkit --config team.toml review release-inventory --revision 5 --output html > review.html
```

Open the HTML export in a browser. It has no scripts, credentials or remote assets.
With the team service running, the authenticated read-only route is
`GET /v1/team/reviews/release-inventory/5` or `/latest` in place of `/5`.
Use a trusted authenticated client that keeps the service bearer out of the browser.
The loopback listener exits with the team service. Keep exported copies private and
manage their lifetime separately.

Each named history is bounded by the smaller of 128 events and the configured journal
limit. Up to one quarter of those slots can hold denials. The separate team audit still
records denied requests after that limit. The original input owns the expiry deadline.
Retention removes the encrypted event rows with the input. An identical re-upload
cannot restore a purged history. Retain historical decryption keys through expiry.
