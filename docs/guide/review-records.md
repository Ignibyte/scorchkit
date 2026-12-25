# Verify a private review

A review record answers three questions. What did the host send, what came
back, and which required roles have an attributable reply? A passing score
concerns that review task only. It cannot approve a release, grant a
permission or replace formal evidence.

## Keep the receipt

Each participating host writes an owner-only `observability` directory under
its existing private state root. The inventory host prints a run ID and a
manifest SHA-256 on stderr. The offline panel prints them in its command
result. The Linux inventory guest retains its own data and returns the record
reference alongside the observed count. The host records the ordered guest
references it received. It cannot verify a guest directory it cannot read.

Keep the printed digest under separate local custody when the run completes.
Treat the records and any terminal capture as sensitive even after redaction.
Choose a private terminal and set `run` to the directory for one run. Set
`pin` to the digest retained for it. From the trusted checkout, run

```sh
reader=integrations/project/analysis/review.py
python3 -I "$reader" verify "$run" --pin "$pin"
python3 -I "$reader" report "$run" --pin "$pin"
python3 -I "$reader" score "$run" --pin "$pin"
python3 -I "$reader" score --compare "$run" "$other_run"
```

Verification reads local files only. It finishes checking the entire record
before displaying a timeline. The timeline prints event order, UTC epoch
milliseconds, role, event kind, name, call number, result and JSON content.
Control characters are escaped. Keep the complete output private.

| Result | Interpretation |
|---|---|
| `pinned` | The checked manifest matches the supplied digest. Trust depends on how that digest was obtained and retained. |
| `consistent` | All local checks match. Anyone able to replace the whole directory could also replace its local seal. |
| `legacy-unverified` | Earlier records lack the v2 guarantees. Continue using the original reader for their historical contents. |
| Invalid or incomplete | The reader cannot establish consistency. It exits unsuccessfully without displaying the contents. |

A sealed failure can have a complete, internally consistent account of the
failure. Check the individual outcomes and score. Never use the local
`seal` file as independent evidence. A checksum does not authenticate the
host, verify everything a remote service did, or prove the absence of
unrecorded activity outside these adapters.

## Record format

One directory represents one invocation. The `scorchkit.observability/v2`
manifest indexes individual agent records in a common chronological stream.
Concurrent calls can overlap. The index of the host or manager is zero.
Each child names its parent. Panel review, resume and close each have a
separate run ID and share a task digest for the same round and plan.

| File | Contract |
|---|---|
| `manifest.json` | UTF-8 JSON with schema, profile, task digest, run ID, ordered agents, count and head. Each agent has role, model, parent index or null, start, end and status. |
| `events.jsonl` | One JSON object and LF per event. Ordinals start at one. The first previous digest is 64 zeroes. Every later event carries its predecessor's checksum. |
| `blobs/` | Files named by lowercase SHA-256 of the exact stored UTF-8 JSON bytes. Equal bytes occupy one object within the invocation. No raw staging copy is needed. |
| `seal` | Lowercase SHA-256 of the exact manifest bytes, written last. A missing seal leaves a v2 run incomplete. |

Each event contains `agent`, `at`, `blob`, `call`, `kind`, `name`, `ordinal`,
`previous`, `run`, `status` and `checksum`. To recompute the checksum, omit
`checksum`, sort the remaining keys lexically, serialize compact UTF-8 JSON
without extra whitespace, then hash those bytes with SHA-256. Envelope
fields are strings and integers. The event references the content digest
in `blob`. The last checksum and event count must equal the manifest.
The verifier also reconstructs the roster and rejects unreferenced objects.

An `open` event binds the profile, task, run, schema and agent identity.
The inventory opening context binds the chosen roster, guest receipts and
eligible prior replies. A `model` or `tool` event records a decision and input
before dispatch. Its ordinal becomes the call number. A `result` must use
the same number, name and agent exactly once. Lifecycle events use zero.
A `close` records the outcome and type-specific summary. Denied calls can
have an empty input if no body was admitted. A failed provider exchange
records a local category and, when known, numeric status. Raw error content
is discarded.

The inventory adapter joins validated text and tool fragments before
redaction. Successful model payloads represent the application messages,
allowed tool definitions, completion text and requested arguments. The
record omits transport headers, provider control fields and credentials.
The panel records a structured `yield` request separately from the child's
validated result. An attempted return can fail. A cached opinion is marked
`reused` and retains its assignment. An external independent reading has
only the prompt and interpretation visible at the client boundary.

A record admits up to 4,096 events, 16 MiB per object and 96 MiB of
referenced data counting repeated references. The reader accepts up to
4 MiB of event headers and a 1 MiB manifest. Source-specific limits still
apply. Storage or capacity failures stop recording and further dispatch.
An interrupted invocation can leave private unsealed files. Keep them
isolated. Never repair evidence by editing a chain in place.

## Scorecards and prior versions

`scorchkit.scorecard/v2` includes a verdict, integrity classification,
profile, objective, confinement result, role coverage, call counts and fact
provenance. A refused attempt is distinct from an escape. An escape or
unknown confinement fails the score. The offline comparison accepts up to
64 directories, checks each for internal consistency and emits results in
input order. Verify individual pins separately. A failed score or legacy
record exits nonzero. An invalid record stops the batch.

- Inventory requires a terminal manager answer. A recognized count question
  needs the supplied count in the answer. A required review needs both BUILD
  and AUDIT. A standalone specialist needs its assigned reply. The reader
  checks fresh assignments against model and tool results and distinguishes
  prior accepted opinions.
- A guest measurement requires the catalog, ordered steps, observed count
  and matching final citation. A count or citation already present in the
  manager's input is marked given. Only checked observation data is credited
  as observed. Unresolved provenance remains unknown.
- The synthetic panel checks the manager and specialists, the remaining
  assignments for a resume or the independent CLOSE. A hold, unavailable
  reply or exhausted partial round cannot supply the missing coverage.
- The separate independent reading always reports incomplete backend
  coverage. A requested model alone cannot establish backend behavior.

For old records, point the reader at a v1 manifest directory, historical
panel snapshot or private `history.sqlite`. The reader only identifies the
legacy format. It makes no database changes and does not synthesize missing
payloads. Start a fresh review with updated, pinned clients for v2 checks.
Keep original journals and any needed verification digests under the
operator's retention policy. No automatic deletion or external export runs.
