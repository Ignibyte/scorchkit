# Exploration ledger

`scorchkit.exploration-ledger/v1` is the provider-neutral record of an application-security
investigation's reasoning and explicit coverage. It complements ScorchKit's canonical targets,
findings, evidence, jobs, attack paths, triage, and model analysis. It does not replace them.

## Boundary

```text
operator / host / model interpretation
                  |
                  v
       untrusted ExplorationLedgerInput
                  |
          normalize + redact
          validate + bound
          derive coverage
          derive frontier
          stable identity
                  |
                  v
       immutable canonical ledger
          |                 |
          v                 v
   explicit gaps       inert ready intents
                            |
                            v
             future ordinary ScorchKit operation
             + fresh engagement authorization
```

The compiler has no engagement, executor, network client, filesystem handle, credential, payload,
prompt, model adapter, or store. A ready intent is not authorized work. Its capability and effect
fields state what a future executor must independently authorize.

## Nodes and relationships

The graph has six node records:

| Node | Meaning | Authority |
|---|---|---|
| goal | Bounded outcome to prove | None; a proven goal requires scanner-proof references |
| hypothesis | Testable statement with append-preserved open/close history | None; close/reopen requires reason and proof |
| intent | Inert proposed operation, dependencies, targets, and required grants | Requirement inventory only |
| fact | Redacted statement supported by typed scanner-proof identities | Reference layer; does not create evidence |
| finding reference | Link to an existing immutable canonical finding | Cannot create or transition a finding |
| hint | Operator, scanner, model-analysis, or host-analysis context | Never proof through the hint record |

Relations are closed and shape-checked:

```text
goal --spawns--> hypothesis --tests--> intent
intent --yields--> fact | finding_reference
fact | finding_reference --supports--> goal | hypothesis
fact | finding_reference --refutes--> hypothesis
hint --suggests--> goal | hypothesis
```

Every hypothesis, intent, fact, finding reference, and hint requires its structural relationship.
Each hypothesis has one owning goal, each intent tests one owning hypothesis, and each fact or
finding reference has one producing intent. A fact can support several questions. Its
`yields` edge always identifies the intent recorded as its producer.
Restoring an older snapshot with competing parent or producer edges returns `Relation`,
even when its recomputed identity matches the stored identity.
Unknown nodes, duplicate identities/edges, wrong-kind references, and invalid relation shapes fail
compilation.

## Hypothesis lifecycle

Hypothesis history starts at sequence zero with `none → open`. Later transitions alternate:

```text
open --reason + proof--> closed --reason + new proof--> open
```

Sequence, prior state, next state, reason, proof references, and final declared state are validated.
History is sorted by sequence for canonical compilation but gaps, repeated states, missing proof,
and state mismatch fail. A closed hypothesis removes its proposed/ready intents from the frontier.

To reopen a question, cite at least one proof reference previously uncited in that question's
history. The check uses the record kind and normalized identity. A decision can cite older
records alongside a new one. A new explanation, host note or model interpretation cannot
satisfy the proof requirement. The component that supplies each reference verifies its source
and ownership.

Declaring a goal fixes its identity and objective across revisions, including the interval
before the first question is attached. A later edit may add proof or declare a follow-up
goal. Rewriting, removing, or reusing the original goal ID for a different record fails
the history check. This check requires the prior snapshot.

When reviewing an edit, call `candidate.validate_history_since(&previous)` with the last accepted
snapshot for that project and run. It validates both snapshots and requires every prior hypothesis
to retain its question, its owning goal's ID and objective, and its complete transition history
as a prefix. The goal can acquire proof and move to the proven state. Reopening
appends a reason and evidence references. Removing a hypothesis, changing its kind or revising an earlier decision
fails even when the edited snapshot is internally consistent.

Restoring one snapshot validates the decisions within it. A saved review containing a reopening supported entirely by
previously cited records returns `History`, even if its stored digest matches.

## Intent dependencies and frontier

Intent dependencies must refer to other intent nodes. Self-dependencies, unknown IDs, and cycles
fail. The compiler evaluates only `proposed` and `ready` intents:

1. the run must be `running`;
2. the owning goal must be open;
3. the owning hypothesis must be open;
4. every dependency must have succeeded;
5. the intent itself must be ready.

Each failed predicate becomes an explicit frontier gap. Ready items sort by descending priority and
then stable intent identity. More than 128 ready items fails the snapshot instead of hiding work.
Running, succeeded, blocked, failed, and cancelled intents remain in lineage but are not candidates.

Frontier items copy exact operation, target, capability, strongest-effect, and expected-evidence
requirements. They have no `authorized`, principal, engagement, credential, request, command, or
payload field. Expected evidence is limited to scanner-proof reference kinds; model analysis, host
analysis, and target identities cannot be declared as the proof an intent should produce.

## Coverage

Coverage is keyed by exact `(surface, risk_area)`, not risk area alone. Required keys and current
entries are canonical sorted sets. Outcomes are:

| Outcome | Required support | Gap behavior |
|---|---|---|
| `reported` | scanner-proof reference | missing proof is a gap |
| `no_issue_found` | scanner-proof reference to the bounded work | missing proof is a gap |
| `ruled_out` | scanner-proof reference and reason | either missing value is a gap |
| `not_applicable` | reason | missing reason is a gap |
| `needs_follow_up` | reason | always remains a follow-up gap |

A required key without an entry is `unexamined`. No finding inventory is consulted, so absence of a
finding can never synthesize a clean row. Compilation requires at least one declared coverage key.
Coverage is `complete` only when the run succeeded and no gap remains. Paused, active, failed,
cancelled, budget-exhausted, and timed-out runs are incomplete even if all current rows are
otherwise sufficient. When comparing a revision with its parent, every previously declared
surface and risk-area pair must remain. Reviewers can add a pair or mark an existing pair
`not_applicable` with a reason. The byte limit on risk-area labels also applies after Unicode lowercasing.

`Evidence`, `Finding`, `AttackPath`, `ModuleOutcome`, and `Test` references can satisfy proof.
`Target`, `ModelAnalysis`, and `HostAnalysis` references cannot. A later adapter must still resolve
each opaque identity, confirm project/engagement ownership, and validate the referenced canonical
record. An evidence digest may recur across findings, scans and projects. A durable review
needs the exact observation selected within its scope.

## Canonicalization and identity

Compilation independently bounds nodes, edges, references, dependencies, coverage rows, text, IDs,
and frontier fan-out. Free text is redacted with the canonical ScorchKit redactor, control
characters are folded to spaces, whitespace is collapsed, and oversize values fail. The compiler
redacts text again if whitespace normalization or lowercasing a risk-area label exposes a
credential assignment. The saved review and its identity use that final text. Identifiers
and operation labels use a narrow ASCII token alphabet and cannot carry commands, URLs with query
values, or prompt text. A namespaced ID such as `test:archive/abc-123` is valid. A
credential assignment such as `password:<value>` returns `Value` during compilation or
restore. Replacing part of an ID with a redaction marker would change which record it names.

Set-like values sort and reject duplicates. Nodes sort by identity, relationships by their complete
tuple, hypothesis transitions by sequence, coverage by exact key, and frontier items by their
documented priority order. The ledger identity is SHA-256 over canonical JSON containing every
field except the identity itself, including derived coverage and frontier documents.

To restore a saved review, pass the JSON document, separately recorded schema and identity to
`ExplorationLedger::from_document`. It checks both metadata fields, recompiles the review and
compares the stored JSON value with the canonical document. PostgreSQL may reorder object keys.
An added empty proof list or explicit null reason changes the document even though a typed
decoder could discard that distinction. Unknown fields, reordered arrays, altered evidence
references and inconsistent derived coverage also fail restoration.

Use `ExplorationLedger::validate` for a snapshot built from public Rust fields. Reference
ownership still requires a lookup in the authenticated project before displaying a saved review.

## Bind a task to a saved ledger

`InvestigationRun::start(task, &ledger)` selects one primary goal from a verified
ledger and produces a separate `scorchkit.investigation-run/v1` document. It records
the run, engagement and target IDs, exact goal ID and objective, completion criteria,
review purpose, and ledger digest. A source review also records the host-resolved
revision ID. Runtime evidence, inventory, and finding reviews can describe work on
existing records. This document carries no execution grants.

Store the document bytes, its independent `identity()` digest and the referenced ledger.
To reopen, retrieve those records inside the authorized scope and call
`InvestigationRun::from_json_bytes(&bytes, &expected_digest, &ledger)`.
To continue, call `run.advance(&previous_ledger, &next_ledger)`. The run preserves
its task and checks the parent reference and revision history before returning a record
with the new ledger digest. These are Rust library operations. The host remains
responsible for trusted ownership, permission checks, and resolving revision labels.

## Save and reopen one snapshot

A host using the team service can keep a compiled review as an encrypted report. The host needs
access to the configured team endpoint. Each team cell has its own object store.

1. Validate the review. Serialize it to JSON and keep its schema and ledger identity.
2. Using the project's operator credentials, send the exact bytes with
   `PUT /v1/team/objects/report`. Use `Content-Type: application/octet-stream` and a fresh
   `x-scorchkit-request-id`. Keep the returned `objectId` with the project, schema and ledger
   identity. This object ID is the SHA-256 of the uploaded bytes. While the report is readable,
   sending the same bytes with a new request ID returns the existing report and its original expiry.
3. A reader in the same team cell can retrieve the bytes after a restart with
   `GET /v1/team/objects/{objectId}` and a fresh request ID. Check the byte digest against
   the saved object ID, then pass the original bytes to
   `ExplorationLedger::from_json_bytes(&bytes, &schema, &identity)`. This catches repeated
   field names, including names spelled with JSON escapes. If a host stores an incoming review
   in PostgreSQL JSONB, run this check before insertion because JSONB collapses repeated names.

An expired report rejects reads. A duplicate upload also fails while the expired row remains.
After cleanup, an authorized operator can upload the original bytes again. The new object has
the same byte digest and a new retention period. Keep the original expiry with a snapshot ID
when the lifetime of that particular archive matters.

Lookup by run name, evidence resolution and concurrent edits are tracked in the
[named review revisions intake](../planning/intake/INTAKE-saved-review-revisions.md).

## Edit a reopened review

Start with the verified snapshot returned by `from_json_bytes`. A host can resume a paused
review using only that snapshot.

```rust
use scorchkit::{ExplorationLedger, ExplorationRunState, ExplorationValidationError};

fn resume(previous: &ExplorationLedger) -> Result<ExplorationLedger, ExplorationValidationError> {
    let mut edit = previous.begin_revision()?;
    edit.input.run_state = ExplorationRunState::Running;
    edit.finish()
}
```

`finish` checks the proposed edit against the saved questions, their earlier decisions and the
declared coverage. It recomputes the list of items ready for review. To keep the result, upload
its serialized bytes as another report and record its object ID, schema, ledger identity and
expiry. Each report can then be retrieved independently within its retention period.

## Verify in the Linux VM

These commands use the source copy inside the configured `scorchkit` Lima VM. The VM must be
running and its checkout must contain the version under test. The first command exercises the
Rust revision API. The second uses the guest PostgreSQL database and restarts the local team
service between saving and reading the first report.

```sh
limactl shell --workdir=/ scorchkit -- scorchkit-build cargo test --offline --locked \
  --test exploration_ledger edit_a_restored_review_without_its_original_input -- --exact

limactl shell --workdir=/ scorchkit -- scorchkit-build \
  env 'DATABASE_URL=postgresql:///scorchkit_test?host=/var/run/postgresql' \
  cargo test --offline --locked --features team --test team_service \
  two_real_cells_isolate_identity_rbac_objects_and_audit -- --exact
```

## Source layout

```text
crates/scorchkit-core/src/exploration.rs   domain types, compiler, validation, identity
crates/scorchkit-core/src/lib.rs           stable core exports
src/lib.rs                                 compatibility facade exports
src/prelude.rs                             common consumer exports
tests/exploration_ledger.rs                external contract and adversarial tests
```

The source contains no agent-vendor or ARTEX compatibility branch. See
[ARTEX clean-room research and port map](artex-clean-room-port.md) for the source-pinned comparison
and deferred adoption sequence.
