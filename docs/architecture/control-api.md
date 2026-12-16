# Control API

ScorchKit exposes one versioned provider-neutral application-service contract for configuration,
engagements, projects, targets, DAST jobs, canonical findings/evidence and triage, application
modules, model-role readiness, reports, and ordered events. The stable DTOs and generated JSON
Schemas live in the `scorchkit-control` package; composed authorization, execution, storage
validation, and transports remain in the root package.

```text
library / storage CLI / MCP / loopback HTTP
                    |
              ControlService
          /          |           \
 engagement policy  ScanJobService  validating PostgreSQL readers
                         |
                 JournaledJobStore
                         |
              ordered bounded events
```

The request and response schema is `scorchkit.control/v1`; events use
`scorchkit.control.event/v1`. `Describe` returns the exact operation inventory plus generated JSON
Schemas. Every collection is page-oriented with a deterministic opaque cursor and a v1 ceiling of
200 items. Configured body, response, journal, event, concurrency, page, and subscriber ceilings
can narrow those protocol limits.

## Authority and configuration

The configured enabled, unexpired engagement remains the only authority. A local-process or
transport-authenticated principal is attribution plus an exact engagement binding, never a grant.
Commands recheck the target, capability, and effect before storage mutation or scanner execution.
Every command carries the exact engagement UUID. Cancellation and recovery authorize local-state
administration, recovery preauthorizes the complete interrupted-job target set before changing any
job, and project deletion locks the project while authorizing every registered target before the
transaction commits. Recovery rejects more than 1,000 simultaneous candidates before changing any
job, avoiding both an unbounded command and a silently partial sweep.
Configuration resolution starts from an explicit safe ceiling, then applies organization, project,
and run patches in order. A later layer can retain or remove values and lower budgets; it cannot add
targets, capabilities, effects, or modules or raise a limit.

New registered and job targets are parsed and stored canonically. Inline credentials, fragments,
and credential-shaped query fields are rejected without echoing their values. Target projections
are redacted as well, so legacy rows cannot expose user information, passwords, sensitive query
values, or fragments through the control boundary.

CLI and MCP control operations translate their existing inputs and renderers around the same
service. They do not receive canonical finding/evidence/triage storage rows. The legacy CLI and MCP
finding-status commands map their old vocabulary into `TransitionFinding`; suppression and
correlation writes are also first-class v1 control commands. Scan-specific orchestration,
schedules, and intelligence remain separate application workflows.

The optional MCP conversation workbench remains above this boundary. It renders the validated
`project_status`, `finding_show`, and `correlate_findings` envelopes and invokes the existing
`finding_update_status` MCP adapter for lifecycle changes. It never receives a database handle,
canonical storage row, bearer, engagement grant, or alternate write command.

Module views include engine-assigned trust and runtime labels. Explicitly configured isolated
extensions appear as `third_party` / `wasm_worker` only after the control service reauthorizes and
digest-validates their exact manifest/module pair; invalid or duplicate registrations fail the
complete catalog query.

## Canonical durable reads

Finding reads deserialize and normalize `raw_finding`, reapply redaction and identity derivation,
and compare every duplicated identity, correlation, module, severity, content, confidence,
lifecycle, timestamp, and scan/project projection. Evidence reads normalize `raw_evidence` and
compare schema, identity, collection time, parent, and scan/project relationships. A malformed or
divergent row fails the complete control query with `canonical_projection_mismatch`; partial data
is never returned. Finding pages use immutable `(first_seen, id)` ordering, evidence pages use
`(collected_at, id)`, and the cursor row itself is revalidated before either continuation query.
Append-preserved agent/model analysis children are bounded and independently checked against their
raw document, schema, identity, parent, and timestamp before being reattached to the canonical
finding returned through control and MCP. The raw evidence and analysis documents retain their
original timestamp precision. For indexed times, the database writer maps a leap second to the
following second with the same fractional part. It then truncates the signed interval from
2000-01-01 UTC to microseconds. Verification checks that precise stored value.
A difference of one microsecond fails verification. Triage and correlation history, suppressions
and stored path transitions use the same comparison. Suppression activation and expiry use the
original instants from the validated document, including fractions smaller than one microsecond.

Triage commands first validate local-state grants, load the complete canonical finding, derive its
runtime, source, artifact, network, or cloud policy target (falling back to the originating scan
target only when the finding location is not independently addressable), and require an exact
`local_state`/`active_safe` authorization. Writes then append one transition, suppression, or
correlation decision transactionally. Reads reconstruct ordered history and validate every raw
child, duplicated column, contributor/evidence owner, exact suppression selector, and current-state
projection. The finding view exposes the whole history and active-suppression verdict; project
reports aggregate canonical triage states and active suppressions. See
[finding triage](finding-triage.md).

## Model readiness

`GetModelReadiness` is a side-effect-free query that returns all six closed analysis roles. Each
entry reports `disabled`, `unconfigured`, `invalid`, `unavailable`, `evaluation_required`, or
`ready` with provider, exact model, execution ownership, and a stable reason when safe. Adapter
paths, endpoints, environment-variable names, and credential values are never projected. Readiness
does not execute a model or authorize a later effect.

## Jobs and events

`JournaledJobStore` observes successful job creates and compare-and-swap commits. It emits compact,
redacted, monotonically sequenced events only after the underlying store accepts the revision. The
process-local journal retains a configured newest window and rejects future or expired cursors.
Live subscribers replay first and then consume broadcast events; lag is repaired from the journal,
or terminates with an explicit reset error when continuity can no longer be proven. Job lists page
at the store boundary using immutable `(created_at, id)` ordering, so the durable 1,000-item
administrative list ceiling cannot silently hide a continuation. Job target projections apply the
same credential and sensitive-query redaction as registered targets.

The v1 Rust package uses `scorchkit_control::ControlTimestampV1` for timestamps in resources,
events, suppression commands, encrypted object metadata and recovery manifests. JSON uses a UTC
string ending in `Z`. Whole seconds have no decimal point. Fractional seconds use three, six or
nine digits. Recorded leap seconds retain the seconds field `60`. Rust consumers can parse and
display the timestamp directly or use `unix_parts()` to preserve the leap second in numeric form.
The control timestamp and `scorchkit_policy::UtcTimestamp` are names for the same Rust type.
All timestamp fields on the public `scorchkit-storage` records use this type. Their database
reader accepts PostgreSQL binary and ISO text timestamps and converts the session offset to UTC.
Nullable timestamps preserve SQL NULL. A present value outside the supported range fails the read.
Existing v1 archives use the same authenticated timestamp bytes.

## Loopback HTTP

The HTTP adapter is compiled with `control-api` and starts only through the explicit
`scorchkit control-api` command. It exposes:

- `GET /v1/description`
- `POST /v1/control`
- `GET /v1/events` using SSE, query `after`, or `Last-Event-ID`

Startup requires an explicit loopback address, one stable subject, the exact active engagement UUID,
and an environment variable containing a 32–4096 byte printable bearer. The token is resolved,
validated, hashed, and zeroized before binding. Each request validates a loopback Host,
authenticates in constant time before routing or body parsing, removes authorization and claimed
identity headers, rechecks engagement eligibility, and applies hard resource bounds. Non-loopback
control hosting, direct TLS, OAuth/OIDC, tenants, RBAC, and multiple selectable engagements remain
unsupported; authenticated remote MCP is the supported remote automation profile.

The optional `team` feature wraps this unchanged application service with a separate
database-per-project routing, RBAC, audit, encrypted-object, and trusted-proxy transport boundary.
It does not widen or retrofit the local control listener. See
[Authenticated team service](team-service.md).

## Optional local console client

The separately locked `apps/scorchkit-console` Rustal app consumes these public HTTP contracts; it
does not call `ControlService`, storage, or execution internals directly. The server holds one
environment-backed bearer and exact engagement binding while the browser talks only to the
console's distinct same-origin loopback listener. Pages validate response schema, request identity,
principal kind, and engagement before rendering. Mutations add Host, Origin, CSRF, body, and route
guards, then send the same v1 commands used by other adapters.

The console mirrors canonical job SSE into a fixed monotonic window and gives browsers finite
same-origin replay responses. It owns no event truth, grant, or durable state. See
[Rustal local console](rustal-console.md).
