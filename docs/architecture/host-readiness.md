# Who checks a proposed host operation

ScorchKit uses the [OWASP MCP Security Taxonomy v0.1 architecture](https://github.com/OWASP/MCP-Taxonomy/blob/b973c6db65fcb44964b7e8fe21de7853f8a26b9e/MCP-SECURITY-TAXONOMY-COMPLETE.md#L173-L206)
as a guide to ownership. The local decision rules below come from ScorchKit's
[general catalog](mcp.md#tools), managed session and packaged workflows.
The taxonomy supplies vocabulary. Its categories supply no permissions,
numerical score or test verdict.

## Enforcement and evidence

| Boundary | Required check | Example and evidence |
|---|---|---|
| Host | Match the approved manifest to the complete set of observed release files and known roles. Check effective configuration and local trust separately. | A missing or edited SESSION skill stops with `file_inventory_mismatch`. The [file comparison test](../../tests/cli/readiness.rs) also covers an unknown path and restoration. |
| Client | Request only operations mapped to this workflow. Stop in order. Do not substitute another route. | A project deletion requested by the planning role stops with `outside_workflow`. [Ordered requests](../../tests/cli/readiness.rs) preserve earlier checks and mark later steps `previous_stop`. |
| Transport | Keep discovery complete and tied to one session type. Require the exact set of published names on that transport. | Managed `review_step` on general stdio stops with `wrong_transport`. A partial catalog yields `catalog_unconfirmed`. The [dedicated client](../../tests/team_service/managed.rs) compares actual discovery and reads `review_catalog`. |
| Server | Check publication and class against the compiled contract. Require a successful reply from the actual server to claim a read. | A matched `list_modules` is a `published_read`. Retired `plan_scan` and an unknown name stop before dispatch. The [independent router check](../../tests/mcp_tools.rs) rejects both even if the caller ignores preflight. |
| Backend | Verify caller authority independently. Enforce applicable grants at the service. A catalog entry cannot establish access to a specific record. | `target_add` on the preparation workflow stops with `independent_authorization_required`. The [preflight tests](../../tests/cli/readiness.rs) exercise every packaged state change without requesting any action. |

## What travels between hosts

The [release adapter](../../src/cli/readiness/release.rs) hashes the packaged files
at build time, reuses the general router's published operation classes and
records the dedicated session separately. The [reader](../../src/cli/readiness.rs)
compares an externally measured file set, catalogs and ordered proposal with
that approved description. Only approved paths are named in diagnostics.
Unrecognized fields such as client claims and category labels invalidate
the document. Pair the report with the exact input via `inventory_sha256`.
The host owns measurement and trusted delivery of the pin. The reader cannot
detect fabricated observations or attest a running binary.

The [package contract](../../bin/host-contract.sh) checks metadata,
role boundaries and instructions. Executable steps enumerate their MCP
operation names in backticks under **Workflow**. Older names appear only in
explanations of unavailable requests. [Integration tests](../../tests/cli/readiness.rs)
compare those sets with the adapter and the published general contract.
[Specialist assignments](../guide/specialist-review.md) bind the reviewed
skill separately from the installation check.

## Cross-host check on 17 December 2026

The [operator walkthrough](../guide/host-readiness.md) covers repeatable
input collection. The release test used clean private copies on macOS and
Linux. Both identified 23 files and 22 general operations and completed
a local `list_modules` read. Each stopped the retired, wrong-transport,
unknown and wrong-role requests. Each detected a missing and a modified
session skill. After restoration the original assignment returned unchanged.

The earlier Mac rehearsal requested Daybreak Blue on an invented panel with
zero replies. The existing trusted project Stop changed `awaiting_evidence`
to `ended_with_gaps`. Two fresh readers produced identical reports.
Linux reproduced the full inline decision from the same fixture and notice.
Only the Mac consumed the trusted callback. The Linux check establishes
portable replay. The [ticket evidence](../planning/knowledge/aar/AAR-057-host-readiness.md)
records the measurements. No account approval or authorization travels with a checkpoint.

See [research and limitations](../research/agent-safety.md#owaspmcp-taxonomy)
for the source version and scope. The evidence policy for producer identity
and independent observations is in [review evidence](review-evidence.md).

## OMP for synthetic rounds

Use the native command for presentation and a local Node controller for
journal ownership, model routing and process limits. The only admitted release
is OMP 19.8.4 on macOS arm64. The [installer](../../integrations/omp/install.ts)
copies a closed inventory into a private directory and returns its release pin.
The operator approves a trusted Rust binary separately before the installer
executes its inventory command. The six role digests must match that inventory.

| Capability observed in the qualification | Decision |
|---|---|
| Native task parent exited successfully after a child failed. A second probe marked plain text complete. | Use separate ephemeral CLI sessions. Require a validated reply and independent Rust replay. |
| Print mode with no tools exposed only yield under a strict output schema. A string failed the boolean probe with exit 4. | Require yield data, role identity, exact fields and byte bounds. Derive authors from distinct host session IDs. |
| Explicit extension loading conflicts with no-tools mode. | Load the packaged extension in an isolated interactive home, disable active tools and use a private Unix socket. Only child sessions get strict print mode. |
| Automatic capability detection sent arithmetic probes. | Declare reasoning support explicitly. Admit one authenticated loopback request per worker. Reject correction attempts and fallback. |
| The offline flag restricts auxiliary routing. | Apply macOS outbound IP filtering separately. All model traffic goes to the per-child loopback simulator. |

The v1 manager context binds the revision and pending roster. A manager
chooses a complete permutation or a hold. Each specialist sees one
digest-matched observation and the corresponding assignment. Only a complete
panel supplies the closer with a closing ID, opinions and formal coverage.
The [protocol](../../integrations/omp/protocol.ts) defines their strict result
shapes. The v1 event binds session, role, scenario and brief digest to the
reply and v1 usage record. Model text stays advisory.

Each v1 handoff stores the original fixture, pinned release, name, budget,
ordered attempts, current Rust request and generated report separately.
The controller publishes an immutable intent before each launch and an outcome
after validation. It links a flushed private file at a new generation, then
atomically replaces a head digest. On restart it checks the chain and allowed
transitions, reconstructs the current request and compares a new Rust result.
A missing outcome remains interrupted. An OS-backed exclusive SQLite transaction
serializes controllers without keeping review records in a database.

These are local consistency checks. Keep external pins to detect full rollback.
The OMP dashboard does not register the Rust trusted Stop hook. The separate
[foundation scenario](../guide/foundation-rehearsal.md) exercises that boundary
and signed lifecycle records. No historical input or scanner contract changes.
