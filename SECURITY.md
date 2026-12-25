# ScorchKit Security Policy

## Review scope

Security review covers the Rust workspace, migrations, scan rules, plugin definitions, scripts,
CI, examples, and documentation that can cause users or agents to run commands.

Pay particular attention to:

- target authorization and scope propagation;
- redirect, DNS, CIDR, localhost, and cloud-metadata boundaries;
- subprocess construction, executable resolution, child cleanup, and output limits;
- credentials, cookies, tokens, cloud identities, evidence, logs, and report redaction;
- MCP authentication, tool annotations, destructive actions, and database isolation;
- plugins, hooks, YAML rules, temporary files, and untrusted scanner output;
- finding provenance, confidence, validation, and agent-generated claims.

## Authorized testing

Only scan systems you own or have explicit permission to test. Authorization must name the target
and permitted effect classes. Registration in a project or inclusion in a prompt is not sufficient
authorization by itself.

ScorchKit uses these effect classes:

- `passive`: reads local data or public metadata without probing the target;
- `active-safe`: sends bounded, non-destructive discovery or validation requests;
- `intrusive`: sends mutation payloads, uploads, high-volume enumeration, or service stress probes;
- `credential-test`: attempts authentication using supplied or generated credentials;
- `exploit`: attempts to obtain execution, persistence, privilege, or lateral movement.

The safety kernel is enforced at the public engine, CLI, MCP, project, and scheduler boundaries.
Every scan requires an `Engagement`; no-engagement configuration fails before a network client,
credential-bearing cloud client, filesystem traversal, or scanner process is created. Project
registration, legacy scope fields, agent manifests, prompts, and host approvals remain context only.

Automated development runs must remain on loopback, mock servers, fixtures, or disposable lab
infrastructure. The test suite never treats a timeout against an external address as success.

## Required invariants

- Every effect is denied unless an engagement policy allows its canonical target, capability, and
  effect class.
- Redirects, resolved IPs, discovered targets, scheduled runs, and subprocess arguments receive the
  same policy check as direct inputs.
- Secrets are redacted from terminal output, structured reports, MCP responses, logs, and stored
  evidence.
- External processes have bounded time, output, filesystem ownership, and termination behavior.
- Agent analysis never replaces or silently changes scanner evidence.
- Model analysis resolves only one exact configured provider/model per role, requires complete
  exact-key evaluation before production use, and remains labeled interpretation without evidence,
  lifecycle, grant, or execution authority. Service-managed inference requires separate external-
  tool and credential-use authorization, canonical redaction, no redirects, no retention, bounded
  input/output/time, and an awaited audit decision before send.
- Finding validation, disposition, correlation, and suppression are append-only children of the
  immutable scanner record. Every user mutation requires an independently bound principal and an
  exact `local-state`/`active-safe` grant for the canonical finding target before storage changes.
  Model analysis is provenance only; suppressions are exact and time-bounded; malformed history or
  duplicated projections fail the complete public read.
- Local run processors use versioned bounded contracts. Their target, module, capability, effect,
  and credential proposals may only narrow the host-built authorization ceiling; finding proposals
  remain separately labeled and cannot replace normalized scanner findings.
- Remote MCP transport requires bearer authentication, exact principal-to-engagement binding,
  loopback backend ownership, host/origin validation, bounded input and sessions, and an explicit
  TLS-termination policy before listening.
- Optional MCP Apps views are presentation only. They render validated canonical tool envelopes
  with text-only DOM construction, have no external domains or browser permissions, and route every
  mutation through an existing authorized MCP tool; capability and client metadata grant nothing.
- The optional Rustal console is a separate loopback-only control client. Its browser never receives
  the control bearer; exact Host, same-origin Origin, CSRF, body, page, response, render, event, and
  replay bounds apply before its server sends an ordinary authenticated control command. Ambient
  HTTP proxies and redirects are disabled for that literal-loopback client. The engagement is
  read-only, and local page membership grants nothing.
- The local control API is absent by default and requires an environment-backed bearer, exact
  principal-to-engagement binding, loopback bind and Host, constant-time credential verification,
  credential scrubbing, and bounded bodies, responses, concurrency, journals, and subscribers.
- The optional team service binds each environment-backed bearer to one subject, role, cell,
  organization, project, and engagement before routing. Cells require distinct live PostgreSQL
  databases, non-overlapping exact-authorized object roots and key rings, per-cell queues,
  journals, quotas, append-only intent/outcome audit, authenticated encryption, and
  distinct-destination snapshot verification. The backend remains loopback-only behind a trusted
  same-host TLS proxy.
- Webhook events are redacted before durable enqueue, and every delivery requires an exact
  `webhook-delivery`/`active-safe` grant for the configured URL, redirects, and resolved addresses.
- Release publication requires one immutable semantic-version tag and revision, exact native
  target/toolchain/features, header-verified bounded binaries, per-subject hashes and SBOMs, signed
  provenance, and complete readback verification before a draft becomes public.
- Third-party extensions require explicitly named, policy-authorized manifests and digest-bound
  WebAssembly modules. They run without WASI or ambient imports in a bounded owned worker; every
  host effect is separately authorized and its awaited audit event is published before it begins,
  and guest output is treated as an untrusted proposal rather than engine evidence or authority.
- Signed extension catalogs accept only configured local regular files and locally configured
  Ed25519 key-to-publisher bindings. Exact payload, manifest, module, permission, provenance, and
  conformance identities are pinned in immutable approvals; active pointers change atomically;
  sequence replay, changed artifacts, and current signed release/key revocations deny before
  worker startup. Missing catalogs permit only exact already-approved offline bytes and cannot
  trigger discovery, fetching, update, or trust enrollment.

The current implementation has direct regression coverage for absence denial, HTTP redirects and
DNS answers, project membership, stored schedule snapshots, CVE-provider endpoints and cache paths,
webhook queue ownership and redaction, authenticated remote MCP identity/session isolation,
process-tree cleanup, terminal-control neutralization, and secret-safe configuration diagnostics.
The executable gate and its exact-worktree receipt remain the delivery evidence.

## Current support boundary

- Default DAST and code profiles, CLI module listing, MCP catalogs, and AI planning expose only
  application source, dependency, artifact, runtime, and attack-path modules. Network, enterprise,
  and cloud-account posture adapters require explicit compatibility selection. Selection never
  supplies an engagement or a missing capability or effect grant.
- Isolated third-party extensions are disabled by default and registered through exact manifest
  paths or explicitly approved signed local-catalog releases. Version 1 supports credential-free,
  no-redirect HTTP `GET` and `HEAD` plus opaque pre-opened inputs; a catalog release can further
  narrow HTTP requests to signed exact origins. Filesystem, credential, subprocess, native-library,
  remote catalog transport, automatic discovery/update, and direct guest storage access are
  unsupported. Trusted Rust modules and legacy command wrappers remain separate in-process or
  configured trust surfaces, not sandboxed extensions.
- Typed local run processors are available only in the standard DAST and code runners. They execute
  through the policy-sealed process owner with exact input, output, and wall-time ceilings. Required
  failures abort; optional failures retain only a redacted degraded outcome. Local notification
  processors are rejected in favor of the durable webhook queue. Legacy checkpoint/phased DAST and
  infra/cloud runners do not gain processor support.
- Provider-neutral model analysis is disabled by default and does not replace the legacy `[ai]`
  compatibility adapters. V1 supports exact host-managed and clean-environment local contract
  processes plus credential-free HTTP(S) service endpoints with environment-indirect bearer
  credentials. ScorchKit does not enroll a model, acquire provider access, select a fallback,
  support provider retention, or grant model output scanner-evidence or policy status. Credential-
  safe readiness is available through the control contract without invoking an adapter.
- Scanner descriptors declare their strongest effect. DAST process authorization reads the same
  canonical tool-effect mapping: Hydra, Kerbrute, NetExec, onesixtyone, and SMBMap require
  `credential-test` and `credential-use`; Commix and Metasploit require `exploit`. The legacy
  web-family Prowler adapter separately requires passive `credential-use` before it can inherit
  cloud credentials.
- Linux, macOS, and Windows are supported. External subprocesses use Unix process groups or Windows
  kill-on-close Job Objects and retain the same descendant-process cleanup guarantee.
- MCP uses local stdio by default. `serve --remote` enables the only supported remote profile:
  stateful Streamable HTTP behind a same-host trusted reverse proxy. The cleartext backend must bind
  to loopback; the proxy must terminate TLS, replace rather than append `X-Forwarded-Proto: https`,
  preserve the public Host, and forward `Authorization`. ScorchKit validates the exact path, Host,
  optional Origin, HTTPS assertion, body and concurrency bounds, body-read deadline, and bearer
  credential before rmcp routing. The proxy must independently enforce public connection, header,
  request, and idle timeouts and rate limits. Credentials are environment references resolved to
  runtime-only SHA-256 digests, and the raw authorization header is removed before rmcp routing.
  Every binding must name the exact enabled, unexpired configured engagement. Each principal owns
  a separate bounded session manager, so session IDs do not cross valid credentials. Direct TLS,
  non-loopback backends, OAuth/OIDC, multi-engagement selection, tenants, and RBAC are not supported.
- UI-capable MCP clients may negotiate one self-contained
  `ui://scorchkit/conversation-workbench/v1` resource for posture, finding, and attack-path results.
  Headless text and structured results remain complete. The resource has empty connect, asset,
  frame, and base-URI domain sets; no direct API, credential, storage, or scanner access; and no
  vendor-specific identity branch. Finding lifecycle changes use `finding_update_status` and its
  unchanged authorization and audit boundary.
- `scorchkit control-api` is the only control HTTP startup path. It binds loopback directly, has no
  remote/public mode, and authenticates before routing or body parsing. Canonical findings and
  evidence are normalized and checked against duplicated durable projections before response
  serialization; finding triage children additionally verify ordered state, exact contributor and
  evidence ownership, suppression scope and time bounds, and current-state parity. Divergence fails
  the complete query.
- A build with `team` adds the separate `scorchkit team-api` startup path. It supports static
  environment-indirect bearer bindings and database-per-project cells only. Direct TLS/public
  binds, OAuth/OIDC/password/session ownership, browser-held bearers, row-shared tenants,
  cross-cell superadministration, cloud object credentials, and in-place restore are unsupported.
  See [team-service architecture](docs/architecture/team-service.md).
- [Saved finding review](docs/guide/saved-findings.md) is an offline
  transformation over bounded standard input and output. Scope labels and
  reviewer hashes are supplied metadata. A matching digest establishes
  consistency with a separately retained value. It cannot authenticate a
  person, a test result or the issuing service. External claims remain
  ARTEX hints. This command has no authorized target effects or project
  mutations. Keep snapshots and trusted digests under separate controls.
- The dedicated managed review transport can restrict a session to a single
  module, name and retained artifact. Its catalog cannot launch a tool. The
  [Linux deployment profile](docs/guide/isolated-review.md) separately isolates
  one static client from the broker's environment, storage and credentials.
  Direct stdio use does not restrict unrelated host processes. A package count
  cannot establish product security, completeness or a deployment inventory.
- Durable CLI and MCP job hosts may deliver configured webhooks through PostgreSQL. Queue records
  contain a destination identity, redacted event payload, and engagement snapshot, never the
  destination URL or authorization value. Each direct and redirected request uses the shared
  policy-owned client under `webhook-delivery`/`active-safe`; resolved addresses are reauthorized.
  Credentials are environment-variable references resolved only for a claimed authorized attempt.
  Queue, payload, batch, timeout, redirect, retry, and backoff bounds are mandatory. Delivery and
  retry cannot change the scan's terminal result. Webhook-enabled stateless MCP startup is rejected.
- CVE provider access is separate from the scan target. NVD or OSV use requires scope grants for the
  provider hostname and resolved addresses plus a path-prefix grant for an existing cache directory.
- Native DNS, TLS, TCP, and infrastructure probes use the engagement-owned network policy. They
  authorize a derived hostname before resolution and every returned address before a query or
  connection. Tests cover denied derived names, mixed answer sets, private and metadata addresses,
  and authorized loopback traffic.
- Native AWS, GCP, and Azure SDK modules are not part of the production registry. Their source is
  compiled only by tests until provider authentication and service requests use a policy-owned
  transport. Production cloud scans expose five bounded external-tool adapters and require exact
  cloud, credential-use, and external-tool grants.
- Release qualification supports four raw native targets and the exact `infra,cloud,mcp` feature
  set. GitHub workflow actions, Rust, Syft, Cosign, and the local Sigstore trusted root are pinned;
  only the aggregate job receives OIDC and release-write permissions. Upgrade proof starts at
  v2.1.0, uses disposable databases, verifies a snapshot before restore into a separate database,
  and never performs a destructive down migration. Implementing the workflow does not authorize a
  live tag or publication.

## Local review callback boundary

The optional Unix review checkpoint is a passive, project-local metadata
capability. Explicit registration requires a matching plan and a nonzero
session UUID. The host callback can only update an existing registration
in the pinned working directory. The adapter uses a private owner-checked
directory, nonblocking exclusive lock, descriptor-relative no-follow file
access, bounded records and atomic replacement. Session and turn IDs are
hashed. Registration, the first child observation and terminal state
provide the local audit record. Event text, transcript paths, credentials
and raw evidence are never stored by the callback. The host must trust
the configured executable independently. A local writer with the same
user identity can replace this data. Retain audit pins separately.

## Vulnerability reports

Include the affected component and version, reproduction steps using a local or authorized target,
impact, and any suggested mitigation. Do not include real credentials, private customer data, or
payloads executed against systems you do not control.

Do not open a public issue for an unpatched vulnerability that could put users at immediate risk.
Use the repository owner's private reporting channel when one is published. Until then, contact the
owner privately before disclosure.

## Saved-review application on Apple silicon

The [project reader](docs/guide/reader.md) is a private, local view for an
authorized operator. Enrollment binds one directory by physical path, device
and inode. Verify the operator, folder and evidence independently. A label
does not authenticate a project or establish authority to disclose a report.

- Passive input includes a bounded status document on stdin, the current
  directory identity and verification of the release files. The reader checks
  the immutable input digest before each read. Imports allow up to 1 MiB and
  15 seconds. The display projection is limited to 32 KiB.
- Local writes cover private project records, selection, last session, an
  exclusive lock, audit events and disposable terminal storage. Opening a
  project, reading, importing, selecting and closing leave versioned events.
  Protect this storage and any recovery copies as private evidence. The audit
  history does not provide tamper resistance against the account owner.
- External execution is limited to the checked reader for eight seconds per
  read and the pinned OMP runtime for eight hours per session. A private
  extension handles text locally. The OMP child has no provider key, enabled
  tools or outbound IP access. The OS profile allows Unix sockets, the runtime,
  local system resources and the session directory. No raw evidence is
  supplied to OMP. Use a trusted account, terminal, OS and publisher build.
  After a forced shutdown, treat leftover temporary directories as sensitive.

### Optional fictional readings

The [operator reading](docs/guide/reader.md#ask-a-live-reader) is a separate
host action outside the scanner and model analysis service. Only the
synthetic status projection is eligible. Its fixture label is an operator
assertion. A private label or digest cannot authorize disclosure.

- **Credential use and outbound HTTPS** require a new local decision. The
  trusted, verified OMP interface displays the summary, questions, model and
  recipients. The host binds a single-use, three-minute confirmation to that
  offer. Each send rechecks the original bytes, approved CLI projection and
  role file. Only the parent can load its Keychain credential after audit.
  It uses one fixed Blackfrost origin, the displayed model, system TLS trust,
  no cookies, redirects, tool protocol, automatic retries or fallbacks.
  The request limit is 2 KiB. The response limit is 64 KiB with a 30-second
  resource timeout and a 35-second host deadline. The provider can retain
  received data under its own terms. Use only authorized fictional material.
- **Local state** includes the daily project request allowance, separate
  attributed interpretations and status events. An audited intent and a
  reserved attempt precede each send. Interruption preserves the unanswered
  state. Answers never enter the evidence store or drive further actions.
  Check the original report independently. The confirmation code and raw
  responses are excluded from long-term storage. Withdrawal hides previous
  interpretations without deleting the private journal or provider copies.
  Keep the original account, clock and journal trusted. Restoring an older
  backup can also restore an older spending count.

### Local package

The [native candidate installer](docs/guide/reader-install.md) is a separate
operator action. It has no network step. The publisher supplies a public
verification key and installer digest independently. Verify both before
trusting the candidate. The publisher generates an ephemeral Ed25519 key,
so the signature binds one candidate and does not establish a lasting
publisher identity. The installer checks the fixed inventory, license and
runtime pins, file hashes, native signatures and executable architecture.
The recorded source revision is an assertion by the builder.

- Installation authorizes owner-local writes in the private reader directory,
  command links in `~/.local/bin` and a minimal zsh profile only on a new
  account missing that path and startup file. Journaled preparation,
  activation, rollback and removal require an exclusive installation lock.
  Diagnostics contain operations, release identities and timestamps.
- External execution covers staged checks with a 15-second deadline. Explicit
  adoption accepts the independent digest of a trusted private native OMP
  command. An ordinary launch outside a project rechecks that copy and
  transfers control to the original program with its original privileges.
  Its separate settings and access policy apply there.
- Credential setup and offline checks require an explicit command. A
  private input stream supplies at most 4 KiB in 15 seconds. Use an
  authenticated local session. The reader records the operation and accesses
  a separate, version-specific Keychain item without attempting to transfer
  previous authorizations. Credentials, project state and history survive
  uninstall. Protect the user account, shell, local backups and terminal.

## Synthetic OMP review capabilities

### Private review records

The offline panel, inventory host and inventory guest have a local-state
capability to create [review records](docs/guide/review-records.md) inside
their existing private roots. Verification is a passive read of explicitly
selected local records. The record writer adds no outbound connection,
credential lookup, model, executable or agent tool. Existing consent and
source limits still apply. Scripted inventory approval covers the current
retention notice. The guest records local measurement calls separately.

The host records admitted content after redaction. Diagnostics use local
categories and numeric status. Protect the original machine, storage,
account and display. Never include secrets in a question. Pattern-based
redaction cannot identify an arbitrary unlabeled value. Each record is
bounded to 4,096 events and 96 MiB of referenced data. Monitor available
space and manage retention locally. A partial write may leave unsealed
private data. Verification requires a complete chain. Retain the manifest
digest independently to detect replacement of an entire record. These
records grant no authority and are separate from metadata-only callbacks.

### Panel rehearsal

The optional Apple silicon rehearsal is a trusted local operator tool. Explicit
installation authorizes private local-state writes to a fresh package and
passive measurement of the selected binaries, role files and fixtures.
A named review authorizes bounded local-state writes, external-tool execution
of the pinned offline reader and OMP, and active-safe communication with the
per-assignment loopback simulator. The release inventory records installation,
and the private journal records intent, identity, outcome, gaps and estimated
usage. There is no target engagement, provider credential or live adapter.
The Rust CLI accepts only the bundled synthetic request in this integration.

The launcher requires private canonical storage and a separate release pin.
It limits specialist concurrency to two. Workers have a fresh environment,
a 20-second outer deadline, a 16 KiB output limit, a one-use random local
token and a request body smaller than 256,000 bytes. The interactive host
has no outbound IP allowance. Workers can reach their own loopback port.
The OS profile permits Unix sockets and normal filesystem access. It is
essential to trust the executable, launcher, operator account and local
machine. Never introduce real records, provider settings or credentials
into this rehearsal. Treat residue after an abrupt process death as private.

## Read-only tmux status

The [viewer](integrations/status/view.py) is an operator-owned local
adapter. It accepts the terminal rendering of an approved
[offline summary](docs/guide/review-status.md). Feed only that rendering
to stdin. A separately supplied SHA-256 binds the selected screen. The
CLI checks the private version and approval before the pipe. The viewer
checks the byte digest, display frame, length and printable character set.
It cannot authenticate a self-supplied pin or infer consent.

- **Passive local input** covers the bounded screen, terminal dimensions
  and measurement of a trusted tmux executable. The screen limit is
  8 KiB, 80 lines and 80 columns. Initial input must finish within ten
  seconds. The executable must be an absolute resolved regular file,
  owned by the user or root, with no group or other write permission.
- **Local state** is confined to a fresh private temporary directory
  containing a dedicated tmux socket. The viewer selects no existing
  server. It creates two empty panes and checks their names, IDs and
  absence of any process or tty. It uses a read-only client, an isolated
  environment, no user configuration, no clipboard and zero history.
- **External tool execution** is limited to the pinned tmux and a
  temporary system sleep during server creation. The bootstrap process
  ends before any display. No model, provider, target, credential,
  application session or shell input is involved. No user-supplied
  command is accepted. Fixed tmux operations have five-second timeouts.
- **Approval and audit** apply to both windows on every attachment.
  The viewer emits local status events on stderr before startup and
  display, on clearing, withdrawal, failure and close. These events omit
  records and comparison values. Capture them privately if required.
  Detach clears the screen and history before the next approval. Ordinary
  interruption, refusal and the five-minute lifetime trigger cleanup.

Trust the local OS, operator account, interpreter, viewer, approved CLI,
terminal and binary installation. A writer with the same privileges
can interfere with these processes or replace stored pins. Abrupt machine
failure or an uncatchable kill can leave private local residue. Treat
terminal recordings and retained copies as sensitive. Reconfirm source
identity, current status and sharing permission outside the viewer.

## OMP release inventory

The [inventory client](docs/guide/omp-inventory.md) is an operator-owned
Mac and Linux integration for a trusted local checkout. It does not add
scanner operations. Treat the guest, its database administrator, the local
account, installed tools, staging sources and both hosts as trusted.

- Passive input includes one of two committed Cargo lockfiles up to 1 MiB,
  an optional 32 KiB build record and the packaged review instructions.
  Only the lockfile enters the guest. Local state includes private stages,
  per-case SQLite history, Linux review records and encrypted objects.
  The guest checks an exact object-root policy. The managed session is pinned
  to the lockfile digest and Cargo inventory module. It cannot start tools.
- Local processes include Git, Lima, the guest CLI and database provisioning,
  the pinned OMP runtime and optional Codex CLI. The host records the selected
  input, intent, session, status and returned opinions. The staged
  `scorchkit --version` records a request and reads the version from the
  same guest executable. The agent receives
  no database secret. Guest storage uses a short-lived authenticated loopback
  service, a private object directory and a separate peer-authenticated role.
  Only the trusted local host may make the storage request.
- Activating or restoring the daily commands is a local state change. The
  installer checks ownership, command targets, PATH, guest and runtime before
  activation. It holds the inventory and available reader installation locks.
  It records the previous links in `switch.json` and actions in
  `installation.log`. Protect the private staging directory, including older
  versions required for rollback. Close reviews before changing the install.
- The passive `stage.py --verify-installed` comparison reads only the
  inventory links and expected private candidate files against the trusted
  checkout. Each installed file read is bounded by its expected size plus
  one byte. The command emits a local pass or failure event and exit status.
  It does not invoke the candidate, write state or contact the guest.
- Blackfrost sharing requires the selected case digest and an operator-provided
  credential. Interactive approval applies to one displayed review and roster.
  Only a foreground yes can request the named OMP Chat entry via the macOS
  Keychain when no environment key was supplied. A decline or a local status
  check does not access that item. Scripted approval requires a recipient
  digest and a separately supplied key. Review the recipient, model and
  summary before use. Live questions
  and role outputs are disclosed. Use nonsensitive text. The parent keeps
  the provider key, uses system TLS to a fixed origin and follows no redirects.
  OMP receives an ephemeral local token and can reach the local adapter over
  loopback. Its OS profile also permits Unix sockets and normal file access.
  This profile depends on a trusted runtime. It is not a general sandbox.
- Requests are limited to 64 KiB, 768 output tokens and 20 attempts per
  invocation. `--request-limit N` can lower the shared allowance for the
  manager and its reviewers. Each invocation starts a new allowance.
  Response bodies are bounded at 512 KiB with a 25-second socket
  timeout. Reviewers have 55 seconds, one provider attempt and a 512-byte
  rationale. The optional Codex interpretation has its own 80-second limit
  and separate credential and provider policy. An operator can decline that
  reading. No response can alter the formal evidence or approve a release.
  The host checks saved opinions against the case, model, role and assignment.
  Unavailable readings retain a bounded category without a provider error
  body. Use `--require-review` for mandatory coverage in any language.

## Offline defense checker

The [defense client](integrations/defense/README.md) is a separate local profile.
Trust the build, image ID, Docker administrator, launcher, interpreter,
operator account and private directories. An operator selects a regular local
inventory of at most 1 MiB and an optional report of at most 16 KiB. Selection is
passive local file access. No file path, Docker request or arbitrary program can
be supplied through an MCP call. Each session keeps a snapshot in memory. Start
a new one after editing either file. A citation identifies measurements and
source bytes. It does not attest provenance or authenticate stored output.

External execution is limited to a local Docker CLI and a fixed image ID on
a Unix socket. One nonroot process reads one inventory through standard input.
Runtime pulls, host mounts, published ports and external networking are absent.
Keep the filesystem read-only and set execution, output, memory and process
limits. Only aggregate metadata can leave the checker. Protect any client that
can separately access files or send those measurements to a provider.

Local state includes a private launcher, optional new reports and a fresh
example directory. The example config binds one fictional inventory and report
to a project-local MCP session. It does not configure a provider or grant trust
to a project. Standard error carries redacted lifecycle events. Keep those
events if an audit trail is required. A failed check or missing reviewer cannot
be treated as a successful measurement or approval.

## Docker project for local review

The signed 1.2 project kit covers ARM64 and AMD64. The local
[1.3 candidate](integrations/project/README.md) requires native Linux ARM64
and a separately verified archive digest. It assumes a trusted
single-user machine, private folders, a trusted local Docker daemon,
a verified distribution and trusted OMP extensions. Docker administrators
control volumes and processes. Checksums detect changes relative to trusted
values. They do not authenticate an issuer. Protect snapshots, original
inputs and handoffs with appropriate host storage controls.

| Capability | Enforcement and audit |
|---|---|
| Passive input | Only selected regular local files, up to 1 MiB for each inventory. Package names and links remain data. The service parses four inventory formats and records counts and citations. |
| Local state | Project identity binds to the physical path and original records volume. The CLI checks managed file digests and records requested, failed and completed project operations under `.local/`. PostgreSQL stores at most 512 observations and verifies row checksums. Restore requires a separate empty project, snapshot digest and valid citations. |
| External execution | The CLI selects a local Unix Docker socket and pinned images. Engine and database have no external network or published ports. Unix peer authentication, an unprivileged role and a stored project ID bind the service to its database. Bounded requests and fixed commands transfer selected files without mounting the project or host socket. |
| Project capabilities | The trusted operator selects input snapshots and explicitly lists permitted checks. Rust binds these grants to the project, accepted footprint, policy, worker image and session. Readiness grants no authority. Discovery reads project state. The existing offline checker is the only worker execution path. The host rechecks readiness before and after execution and records fixed local events. Tool calls have no file, grant, provider or command parameters. |
| Worker receipts | Local operator grants cover one of four closed operations. A fixed command can count packages inside the verified worker. No tool chooses its command, image, inputs or grant. The checker and package query run without network or mounts as 65534 with a read-only root, dropped capabilities, no new privileges, one CPU, 160 MiB memory and 12 processes. Limit the image to 12 seconds, the Docker client to 20 seconds and worker stdout to less than 16 KiB. The Rust service records attempts and commits an independently checked aggregate and application occurrence in one transaction. The private project stores no raw worker documents. |
| Assigned offline SBOM | Use the managed check budget and immutable plan digests. The manager or assigned BUILD role may request one native Cargo generation or a supported flat document profile. Select non-executable local data only. A primary document and generated output are each at most 1 MiB. The optional prior document is at most 128 KiB. No archive reader, dependency retrieval, schema resolution outside embedded data, network, helper process or package execution. Persist aggregates, digest and actor with the decision. The CLI may request a private, exclusive digest-named output under .local. An authorized identical retry can recover only that validated digest. Exclude document bytes from MCP, audit and history. A comparison describes declared membership only. |
| Assigned release verification | Read one pinned artifact of at most 1 MiB plus an optional 16 KiB public statement, only for an approved managed BUILD or manager check. Match exact public issuer and producer pins, service clock, current revision, subject and artifact. Validity must cover the remaining review. Withdrawn approval leaves the release open. Preserve the original observation and require a fresh policy revision when trust changes. Count explicit SPDX license fields separately. No signing, network, private keys, legal verdict, project keyring or external program. The operator must retain and review the original material privately. |
| Assigned report reconciliation | Read only one operator-pinned, non-executable regular file of at most 1 MiB for the manager or assigned EVIDENCE principal. Reuse the local saved projection or read bounded SARIF 2.1.0 summary metadata. Treat every external claim and instruction as untrusted. Never fetch, expand, execute or display report content. Keep counts, fixed labels, digests and scoped receipt links. Persist at most 128 hashed identifiers per reconciled source under the review transaction. Authenticate both manager authorities before grouping across the same accepted release, policy and subject. External reconciliation proves only what metadata was supplied. No new assessment or scanner proof. |
| Supplementary configuration evidence | The manager or assigned CONFIG principal may compare only a named response class and key with the approved plan. Bound the non-executable capture and optional intent to 16 KiB each at selection and in the service. Use a closed vocabulary, no arbitrary headers, URLs, cookies, credentials, HTTP, general policy code or configuration changes. Require complete evidence and an exact, current deployment, policy and review deadline. Keep citations for both inputs and the policy rule. Flag a superseded decision without allowing stale operations. Supplementary receipts cannot satisfy formal controls. |
| Supplementary certificate dates | The manager or assigned CONFIG reviewer may select a single non-executable public certificate up to 16 KiB. Check the selected digest, deployment, environment, build membership, reference second and warning window in the service. Reject mixed documents and private material. Keep dates, fingerprints and approved context only. No issuer or hostname claim, live service check, trust decision, key handling or external command. |
| Saved formal controls | One manager or the exact BUILD, TENANT, SESSION or AUDIT specialist can read a pinned, non-executable controls/v1 file up to 512 KiB and a separately selected public-key record up to 16 KiB. Require the accepted plan digest, fixture mode, current signer, build membership, revision and producer policy for a verified result. Preserve matching failures, gaps, withdrawal edges and explicit policy exclusions. Suppress original fields, keys and signatures. No accounts, sign-in or sign-out, remote requests, test execution, authoritative claim from an unsigned record or system change. |
| Managed specialist round | Use the same formal reader, immutable assignment IDs and approved input pins for one round per managed plan. Only the manager may reserve private authority files for applicable specialist roles and a distinct closer. Bind unique declared session pseudonyms, skill digests and source references. Revalidate role, ancestors, remaining bounds, child delivery, observed citation and stale identities. Preserve gaps and typed opinions separately. Require formal return and final independent attestation before clearance. Session declarations and client discovery cannot prove live reviewer identity or authority. |
| Assigned repair review | Use only the selected private control file up to 512 KiB and approved public key up to 16 KiB. Require a manager or EVIDENCE grant, pinned plan and issuer, matching subject fix revision, exact repair scope and signed history. Store checksummed decisions in the project transaction. A new decision must extend the prior history with fresh evidence for that case. A manager may acknowledge an open decision once for up to 30 days. Exceptions convey no proof or execution rights. No change, retest execution, network or publication. |
| Managed report and disclosure | Private current review reads require the manager. Comparisons require both manager bindings for the same project and subject. Sharing also requires the local operator key, a single selected question, an opaque nonzero SHA-256 recipient identity, an expiry within one day and within the assignment, and an exact approved record with no withdrawal. Recheck inside the project lock. Release only a fixed vocabulary through bounded stdout. No raw inputs, external loads, host submissions or automatic disclosure. An offline copy requires separate handling and cannot be recalled. |
| Local kit installation | Use an independently checked archive digest and a temporary build key for the local seal. The system verifier checks the signed manifest. Installation checks payloads and conflicting local tags before switching the user command. Startup may load verified archives from local storage. Keep prior binaries, private project and original volume. Check the release, managed files, available storage and stopped services before switching versions. Keep the private transition journal for retry and record install and project actions. No new account, host trust, network target or publisher identity. |
| Local acceptance | Use only disposable projects and approved fictional files. Each client has an isolated profile and each principal has a separate authority. The OMP conversation responder is restricted to loopback. A discovery from a different connection grants no rights. Keep test receipts and archive digests separate from product evidence. No provider credentials, live reviewer conclusion or rollout. |
| Offline pilot readiness | A passive operator command verifies an externally trusted owner key, exact packet digest, mode, expiry and separate acknowledgment before returning a private summary. Pending approval consumes no stdin. Bound the input to 1,536 KiB with a 512 KiB limit per embedded control request. Recheck expiry during reads. Emit redacted audit outcomes and at most 128 KiB of JSON. Keep recipients and retention under the custodian’s control. No workspace reads, new persistence, deployment, provider calls or publication. |
| Assigned BUILD comparison | The operator pins each selected input in a fresh plan, including an independent SHA-256 issuer key pin for signed evidence. Permit the manager or assigned BUILD principal only. Read at most 1 MiB of inventory, 128 KiB of optional workspace JSON and 16 KiB of optional signed metadata. Compare local data in the Rust service under the same project lock, deadline, call and event limits. No package commands, source traversal, network, private keys or model calls. Persist bounded aggregate counts, reason codes, input digests and cited results. Exact source-free Cargo matches explain field absence only. Verify independent Ed25519 binding against the current footprint and retain conflicting evidence as open. |
| Project manager | The manager-only summary reads verified local release, operation and assignment records. The fictional example uses the shipped inventory, a matching first-release preview and explicit approval. The operator can explicitly install an exclusive project-only Codex configuration in a private physical directory. Keep that file and authority paths out of version control. No profile edits, auto-trust, credential reads, model calls, data export or automatic reviewer fallback. Preserve up to eight reported negative reviewer states with pseudonymous references. A reported refusal ends that route. A connection, report or launcher check cannot assert Daybreak Blue access or an opinion. |
| Managed assignments | The trusted local operator initiates a managed review on a fresh current plan. The kit creates a private random key and holds its digest in the original database. Use one independently issued private file per assignment. The service checks ancestry, plan, project, expiry and scope under the project transaction. It keeps protected measurements out of unbound histories and requires an independent closing assignment. Bound each review to 32 assignments including the manager, two levels of descendants, 512 accepted changes and 4096 stored decisions. Reserve space for terminal actions. After 3072 records, emit redacted reads, denials and retries to the service log. A connection or optional local callback records only bounded, redacted observations. Neither can supply evidence or approve a transition. The local account, Docker administrator and operator remain trusted. A shared OS account cannot isolate unrelated shell access. |
| Release reviews | Select a local typed plan up to 16 KiB. The Rust service resolves its accepted snapshot, limits it to 32 questions, 16 dependencies per question and 32 calls within 24 hours, and reserves operations in the same transaction as worker attempts. Only record an explicitly linked or requested, validated local measurement against the exact application input. A component association remains a declaration. Ready work, imported rows and model text grant nothing. The local volume retains at most 128 reviews and 128 events per review. |
| Private release footprint (1.3 candidate) | The trusted local operator selects one regular declaration up to 16 KiB. Rust validates the existing project binding, up to 32 components, relationship types and scoped inventory references. One exact parent and file digest are bound to a random five-minute preview. The service serializes acceptance and retains up to 128 revisions and 128 pending previews. The CLI and engine record fixed actions and outcomes without paths, declarations or approval handles. |
| Local reports | A short-lived, offline compiler uses a frozen SDK, restricted resources and an explicit source list. The interpreter allows no imports, caps memory at 4 MiB and meters fuel. Output is at most 4096 bytes of untrusted text. Reports and opinions cannot replace a retained observation. |
| Host and provider | Opening a project can run host extensions. Review them before opening OMP. Native OMP owns provider configuration, local sessions, tool approval and any provider traffic. The interactive hook adds cached project and revision metadata to its manager prompt. Choose an authorized provider before prompting. Approve only appropriate briefs, file access and tool actions. |
| Distribution network | The optional online launcher trusts the initial GitHub package. It verifies signed catalogs with a pinned P-256 public key, accepts bounded HTTPS responses from the distribution repository, and requests pinned images through the local Docker daemon. A missing registry image permits only a checksummed GitHub release download with a single restricted HTTPS redirect to the release asset host. No project supplies these URLs. |
| Distribution storage and execution | User-owned physical directories hold the signed CLI, previous versions and per-project rollback markers. The launcher verifies CLI and image identities, serializes installation and logs action state in `~/.local/share/scorchkit-project/channel/events.ndjson`. Explicit `--adopt` accepts only the corresponding byte-identical offline link. OMP starts in the new directory after the health check. |
| Release management | A maintainer verifies the exact offline input and build revision and signs the catalog outside the repository. The publisher only targets the public distribution repository. It checks the allowlist, draft assets, Git tree, publisher identity and version ordering before promotion. GitHub release history and workflow logs record publication. Registry publication uses the distribution workflow token with package write access. |

The [footprint](integrations/project/template/docs/reference/inputs.md#private-release-footprint)
is private project context. It supplies no target or provider authorization.
An observation can corroborate an input digest only when that occurrence
has a measurement receipt from this project. Release, source, policy and
deployment identifiers remain operator assertions. The local account and
Docker administrator are trusted. Checksums detect accidental divergence.
Keep original records, declarations and logs privately. The v1 inventory
export transfers neither the release chain nor local measurement authority.
The older 1.2 CLI cannot display that history or check for its presence
before restoring observations. Always restore into a new project.

The [distribution guide](integrations/project/distribution/README.md)
describes trust on first use, independent verification, registry publication
and rollback. Installing via npx executes the selected GitHub package.
Verify the launcher and publisher independently when that initial trust
is insufficient. Keep the private key outside both repositories.

The project setup skill is editable guidance. It never provisions an
account. Review changes to that skill before following them. Keep any
credential helper in the trusted user profile. A provider configured
there can also be used outside a project. Check the selected model before
sharing a project summary. A successful model listing alone proves
neither authentication nor delegation.

The maintainer builds from a trusted checkout with pinned public base
images. The operator must verify the archive against a separately trusted
digest before extraction. Installation reads fixed payload names, checks
their embedded digests and stages files in a per-user release directory.
It records requested and completed or failed operations in
`~/.local/share/scorchkit-project/install.ndjson`. Switching an existing
managed command requires explicit activation. An unrelated command
blocks installation. The installer never changes OMP or shell profiles.

The Docker CLI must use a local Unix socket. The selected release pins
the architecture and identities of the service, database and compiler.
The services have pulling disabled. Loading a missing image verifies
the bundled archive before invoking Docker. Explicit emulation assumes
a trusted host that already supports it. On the prepared Mac, switching the default OMP link
uses the existing installation locks and log. It requires the expected
old links and verified native binary and does not migrate credentials.
