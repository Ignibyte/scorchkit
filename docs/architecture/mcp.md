# MCP server

ScorchKit exposes its security engine through local stdio MCP by default and an optional
authenticated Streamable HTTP host. Codex is the preferred client, but both transports use standard
MCP types and have no vendor-specific authorization path.

Catalog queries and saved-run reviews work without a database. Project and finding records use the configured PostgreSQL database.

## Process and trust boundary

Local stdio and authenticated HTTP share one router. Discovery and direct invocation both use its published operation list. The server rejects a retired name before decoding its arguments or calling a handler. A legacy request receives JSON-RPC error `-32602` with the message `tool not found`. Adding a run ID to that request has the same outcome.

The local process or authenticated HTTP session supplies the principal. Tool availability, the client name and target registration grant no authority to run an external program. The VM and the permissions of the agent process govern programs started outside MCP.

## Server state

```rust
pub struct ScorchKitServer {
    pub(crate) config: Arc<AppConfig>,
    pub(crate) pool: Option<PgPool>,
    pub(crate) jobs: ScanJobService,
    pub(crate) transport_principal: McpTransportPrincipal,
}
```

`rmcp` generates tool dispatch and input schemas. `mcp::contract` decorates that generated router
from one exhaustive inventory before it is exposed: every route receives the shared output schema,
complete annotations, a behavior class, and version metadata. Resource and prompt handlers implement
the matching `ServerHandler` methods directly. Business logic remains in `do_*` methods so contract
adaptation cannot change policy, persistence, or scan behavior.

## Tools

Both transports publish the following 22 tools.

| Group | Tools |
|---|---|
| Catalog | `list_modules`, `list_code_modules`, `check_tools`, `supply_chain_cache_status` |
| Saved review | `review_saved_run` |
| Projects | `project_create`, `project_delete`, `project_list`, `project_show`, `project_status` |
| Targets | `target_add`, `target_list`, `target_remove` |
| Evidence | `project_findings`, `finding_show`, `finding_update_status`, `correlate_findings`, `import_application_evidence` |
| Existing work | `scan_job_status`, `scan_job_cancel`, `scan_progress` |
| Database | `db_migrate` |

Send the original run and ledger as JSON strings in `run_json` and `ledger_json`, with their previously recorded `run_digest` and `ledger_digest`. The ledger input limit is one MiB. The run verifier applies its existing 16 KiB limit. The tool checks each digest, validates the ledger, and verifies that the run names its goal and ledger. It returns the run and goal IDs, objective, purpose, completion criteria, digests, recorded state and coverage counts. The supplied documents stay in the request. Ownership checks are required separately for access to stored records.

Both general transports retired planning, scanner launches, scheduling and
resumption. Refresh the tool list and report unavailable work.

### Managed inventory session

The dedicated [managed review](../guide/managed-review.md) starts with
`review --managed`. Its private stdio session exposes only `review_catalog`
and `review_step` for the bound input. It cannot launch scanners. The
[isolated client](../guide/isolated-review.md) adds Linux process controls.
A general MCP connection does not inherit this isolation.

## Result and caller contract

Every successfully routed tool call returns `structuredContent` using
`scorchkit.mcp.tool-result/v1`:

```json
{
  "schemaVersion": "scorchkit.mcp.tool-result/v1",
  "tool": "project_list",
  "toolClass": "read",
  "principal": {
    "kind": "local_process",
    "subject": "local-mcp-process",
    "clientAttribution": {"name": "codex", "version": "...", "trusted": false}
  },
  "outcome": "success",
  "result": []
}
```

The result field carries the tool's existing JSON value, or a string when the legacy result was not
JSON. A routed business failure uses the same envelope with `outcome=error`, a stable error code and
terminal-safe message, and MCP `isError=true`. Parameter decoding can fail before a safe routed
context exists; rmcp retains ownership of that protocol-level error.

The text content remains byte-for-byte compatible for successful calls so pre-SK-032 clients can
continue decoding the original result. New hosts should prefer `structuredContent`, verify the
schema version and tool name, and use the text block only as a compatibility fallback.

## Conversation-native workbench

The server advertises the stable `io.modelcontextprotocol/ui` extension with the single supported
MIME type `text/html;profile=mcp-app`. A client receives nested `ui.resourceUri` metadata only when
its initialization capabilities advertise that exact extension and MIME type. Negotiation never
examines client implementation name or version. The three associated read tools are:

| Tool | View |
|---|---|
| `project_status` | scan coverage, posture metrics, severity/status breakdown, trend, and unresolved findings |
| `finding_show` | canonical scanner evidence, separately labeled model analysis, triage history, and remediation |
| `correlate_findings` | canonical attack paths, evidence gaps, and separately labeled legacy unverified chains |

All three retain their complete text block and `scorchkit.mcp.tool-result/v1` structured envelope.
Headless clients receive no `ui` tool metadata and lose no data or workflow. The component validates
the schema, exact tool, success outcome, and object result before rendering. Untrusted values enter
the document only through text nodes; malformed or unsupported data produces a visible fallback.

`ui://scorchkit/conversation-workbench/v1` is a compile-time HTML/CSS/JavaScript resource. It has
empty connect, resource, frame, and base-URI domain sets; no browser permissions, external assets,
credential access, direct API client, database handle, or persistent browser storage. It branches
only on negotiated capability, host display context, and the exact result tool—not on a vendor or
client name. A finding lifecycle action sends the ordinary `tools/call` request for
`finding_update_status`; the MCP/control path repeats its existing authorization, canonical read,
append-only write, audit, and redaction rules.

Local stdio records `kind=local_process` and subject `local-mcp-process`. Remote HTTP records
`kind=authenticated_bearer` and the subject selected by the matched runtime credential binding.
Remote startup separately proves that binding names the exact configured engagement UUID. MCP
client name and version remain self-asserted and explicitly `trusted=false` on both transports; a
client calling itself an administrator gains nothing. The transport principal selects a remote
session boundary but grants no target, capability, or effect. The immutable engagement and engine
policy still decide every operation.

## Behavior classes and annotations

Each published operation includes a behavior class and the `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint` annotations. These describe the operation to clients. The server controls dispatch through the explicit list in `scorchkit_mcp::contract::PUBLISHED_TOOLS`.

## Resources

Resources provide read-only project data as `application/json` plus the optional MCP Apps resource:

| URI | Value |
|---|---|
| `scorchkit://projects` | all projects |
| `scorchkit://projects/{project_id}` | project detail |
| `scorchkit://projects/{project_id}/scans` | scan history |
| `scorchkit://projects/{project_id}/scans/{scan_id}` | one scan |
| `scorchkit://projects/{project_id}/findings` | tracked findings |
| `scorchkit://projects/{project_id}/findings/{finding_id}` | one finding |
| `ui://scorchkit/conversation-workbench/v1` | self-contained optional result workbench |

The UI resource is available without PostgreSQL; project resources retain their database
requirement. The five parameterized project forms are also advertised as resource templates. There
is no subscription or push-notification protocol.

## Prompts

The server advertises five host-neutral workflow prompts:

| Prompt | Required input |
|---|---|
| `full-web-assessment` | `target` |
| `investigate-finding` | `finding_id` |
| `remediation-plan` | `project` |
| `compare-scans` | `project` |
| `executive-summary` | `project` |

The web assessment template starts with the objective, authorized scope, and evidence
criteria. The finding template reviews the original observation and available remediation
evidence. Both accept the caller's identifier as data in the user message. The assistant
message describes the review task. Prompts grant no scope or effects.

## Local startup

For catalog and supplied-record reviews, start the stdio server without a database URL:

```bash
scorchkit serve
```

For persistent projects and cross-process jobs, migrate the database and start with its URL:

```bash
cargo build --release --features mcp
DATABASE_URL=postgresql://localhost/scorchkit scorchkit db migrate
DATABASE_URL=postgresql://localhost/scorchkit scorchkit serve
```

A generic local MCP client can use this configuration.

```json
{
  "mcpServers": {
    "scorchkit": {
      "command": "scorchkit",
      "args": ["serve"],
      "env": {
        "DATABASE_URL": "postgresql://localhost/scorchkit"
      }
    }
  }
}
```

Keep database credentials outside committed files. Use the host's protected environment or secret
store.

## Remote transport

`scorchkit serve --remote` starts stateful Streamable HTTP at the fixed `/mcp` path only after the
complete `[mcp.remote]` configuration passes. The supported deployment is deliberately narrow:

```text
client -- TLS --> same-host reverse proxy -- cleartext loopback --> ScorchKit
```

The backend address must be loopback. The proxy must replace `X-Forwarded-Proto` with the single
exact value `https`, preserve an allowed public Host, and forward bearer authorization. ScorchKit
checks the path, HTTPS assertion, exact Host, optional exact HTTPS Origin, body ceiling, and global
in-flight ceiling before rmcp parses the message. Body reads have a 30-second deadline, and the raw
authorization header is removed before routing. Missing Origin is valid for non-browser clients.
The public proxy must independently bound connection counts and connection, header, request, and
idle time because those phases begin before the loopback application handler.

Bindings name a stable subject, the exact configured engagement UUID, and an environment variable.
Token values are validated at startup, hashed with SHA-256, zeroized, and matched across the entire
bounded digest list in constant time. Missing, duplicate, short, malformed, mismatched, disabled, or
expired bindings fail before listening. Credential values are absent from serializable config,
`Debug`, responses, logs, and errors.

Each binding selects its own rmcp service and bounded stateful session manager. A session ID used
with another valid bearer therefore resolves as unknown. Initialization is serialized around the
session ceiling, and rejected initialization is cleaned up so malformed traffic cannot consume a
slot. Negotiated client metadata remains untrusted attribution inside that principal-owned session.

Direct TLS certificate handling, non-loopback backends, a proxy on another host, OAuth/OIDC,
multi-engagement selection, tenant isolation, RBAC, and remote queue administration are not part of
this profile. Do not expose stdio through a wrapper or broaden the cleartext listener.

## Tests and delivery evidence

`tests/mcp_tools.rs` integration checks use a migrated disposable database, duplex transports,
and real loopback HTTP. They cover authenticated startup denials, TLS/Host/Origin/body/concurrency
guards, credential secrecy, session ceilings and cross-principal isolation, failed-initialization
cleanup, authenticated principal projection, retired launch denials, the exact published tool
inventory and schema snapshot, annotations, structured success
and failure, spoofed client attribution, saved-run reviews over duplex MCP transport, project
membership, schedule snapshots, one-slot concurrency, N-caller at-most-once execution, finding
lifecycle, resources, and prompts. Delivery gates 17–19 run a disposable loopback Node/Chrome harness for handshake,
malicious-text containment, exact lifecycle action, all three representative render shapes, narrow
and forced-high-contrast presentation, reviewed CSS digest, and forbidden source/asset patterns.
Direct test commands may skip database cases
when `DATABASE_URL` is absent. Delivery gate 21 treats a missing database as failure, and gate 22
executes the CLI/MCP contract lane.

## Source layout

```text
crates/scorchkit-mcp/src/
  contract.rs      tool inventory, annotations, result envelope, and caller context types
  types.rs         deserializable, JSON-schema input types
  instructions.rs  host-neutral server instructions
src/mcp/
  contract.rs      rmcp router and structured-result adapter over package contracts
  server.rs        shared server state, recovery lifecycle, stdio and remote startup
  remote.rs        authenticated bounded Streamable HTTP adapter and session isolation
  tools.rs         tool wrappers and underlying business methods
  types.rs         compatibility re-exports
  resources.rs     URI parser, listings, templates, and JSON/UI resource reads
  conversation-workbench.html  self-contained MCP Apps component
  prompts.rs       five workflow prompts and compatibility-only unverified correlation rules
  instructions.rs  compatibility re-exports
```
