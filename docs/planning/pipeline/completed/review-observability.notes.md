---
title: Verify and evaluate private inventory and review records offline — notes
pipeline_id: 5bb82ec0-4ee7-4a60-81b2-425fc3dcffee
---

# Verify and evaluate private inventory and review records offline — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

### Preflight and scope

- Ran `bash bin/pipeline.sh doctor` and `bash bin/pipeline.sh status`. No active pipeline or active bulletin. The hook was ready. The shell lacked both a configured database URL and a PostgreSQL readiness client for gate 21. Two existing untracked build directories remain outside the ticket.
- Read the constitution, agent instructions, security policy, both roadmaps, handoff, knowledge register and the review evidence architecture. Reviewed the 062 and 128 records. Created TICKET-129 with the repository script.
- The requested scope spans offensive and defensive workflows. This proposal covers private inventory and defensive review records. It excludes offensive tooling, assessment replay and reconnaissance evaluation. Leave the closed release, engagement producer, scorer and confinement hook unchanged. Recognize legacy metadata without asserting that v1 attests content.
- The user requests sign-off before implementation. The pipeline also requires explicit confirmation of plan and design. Plan confirmation pending. No authority to pass either phase inferred from the initial request.

### What the existing records establish

- The inventory host in `integrations/inventory/review.py` tracks attempts and saved role outcomes in SQLite. It accepts a checked provider stream before handing it to OMP. A tool turn can suppress intermediate prose. The inventory extension exposes one opinion tool. Reusing a result does not send a new provider request. The guest makes separate local catalog and review calls.
- The independent reader exposes a prompt and terminal response. Its external backend selection and internal calls are unconfirmed. An event at this boundary cannot establish full provider visibility.
- The OMP panel uses a different journal. Its controller can run two specialists concurrently, resume a round and dispatch CLOSE separately. Its fixture provider checks one structured response per session. The project template extension adds cached context to interactive manager prompts only. Seeing this hook load is insufficient evidence of call capture.
- The inventory guide currently promises to discard chat and manager answers. Disclose the proposed retention change, protect the new records, and preserve the rules for denial, consent, budgets and formal evidence. The old metadata-only callback stays separate.

### Recalled knowledge and verification

- PR-scorchkit-inventory-completion-001 and PR-scorchkit-inventory-coverage-001 require checks of the actual terminal response, assignments and selected model. Test interrupted replies, a false completion claim and successful reuse separately.
- PR-scorchkit-omp-journal-001 and PR-scorchkit-evidence-coverage-001 require independent expectations for children, attempts and termination. Check tail loss and a substituted run against a separately retained digest.
- TICKET-128 requires locally defined error text and numeric HTTP status only. PR-scorchkit-multitoken-secret-redaction-001 adds split credential fixtures. Check every output stream, SQLite, the blob store, temporary files and both terminal streams.
- Use public CLI integration tests for all requested storage, checksum and redaction cases under constitution §7. Use disposable homes and local simulated responses only. Never contact a provider, target or live project for validation.
- The normal delivery path requires a current `just validate` receipt, archival, a second `just validate` and a matching final receipt. No validation or delivery evidence claimed at plan.

### Planning checks

- `bash bin/pipeline.sh check` found one active pipeline. Compared all 18 EARS rows in the ticket and spec, checked links and template markers, and ran `git diff --check` and `typos` on the planning changes. All passed.
- `bash bin/console.sh preflight` passed. The installed inventory OMP candidate matched the release pin. Node 24, Python 3.9 and tmux are present. Database configuration, PostgreSQL client tools and ChromeDriver were unavailable in the current shell. No services started or profiles changed.
- Requested operator approval for the defensive scope and retention change. Leave the pipeline in plan until the operator responds.
- The operator responded “lets build this” to the scoped plan and retention decision. Proceed with the private inventory and offline review work in TICKET-129. This does not authorize a live provider call or a change to an installed client.

## Phase 2 — Design

### Architecture and confirmation

- The operator's instruction to build the linked plan confirms its design decisions for a local redacted CAS, ordered call checksums, separate trusted digest, host-visible evidence, role coverage and offline evaluation. Implement that design within the documented review hosts. Use the same bounded confirmation practice as TICKET-128. The earlier sign-off grants no live execution, installed profile changes or disclosure.
- One invocation owns a private directory and a single ordered stream. Each agent opens and closes its own record there with identity, model, parent and task. Serialize concurrent appends. Bind the roster and terminal outcomes into the manifest. A guest retains its private trace locally and returns a digest reference. Each panel command has its own trace linked to the round. Review history remains authoritative across restarts.
- Store reviewed UTF-8 JSON in per-run SHA-256 objects. Log the sanitized input before dispatch. Append the full permitted result or a local failure outcome against that same call. Hash deterministic event fields including the previous checksum, ordinal, run and content digest. Seal the completed manifest last. Expose a separate digest for operator custody. A local seal alone establishes internal consistency only.
- Use the Python writer in the inventory host and Linux guest. The synthetic Node host writes the same wire format directly with its existing runtime. Use one Python reader to check both implementations. Keep model control fields, headers and raw error data out of records. Reassemble split answers before redaction. Record cached results, refusals, incomplete attempts and unobservable backends distinctly.
- Private, physical, owner-only directories under the existing state roots bound local writes. Enforce exclusive creates, size and count limits, synchronous persistence, failure before further dispatch, and read-only verification before display. Bind v2 retention to the approval digest and interactive disclosure. Keep existing role selection, caps, provider transport, child isolation, signed inputs and formal decisions unchanged.
- The offline commands verify, report and score individual or batched reviews. Require known confinement evidence and role-specific completion before passing. Compare supplied and subsequently observed facts without crediting an unsupported assertion. Legacy records get an explicit assurance gap and no retroactive seal.

### File manifest

- `integrations/inventory/` owns the shared Python record writer, host and guest adapters, staging and simulated CLI coverage. `integrations/omp/` owns the synthetic writer, provider and orchestration adapters, pinned release list and installation rehearsal.
- `integrations/project/analysis/` owns the offline review reader, report, evaluation and public contract checks. Leave the engagement harness and production binary untouched.
- Update the inventory and OMP guides, schema reference, security policy, changelog, knowledge register and ticket records. Keep the existing Mac regression entry points in CI and the gate.

### Regression test plan

- Use real staged commands and pinned OMP with disposable homes, a fixture guest and simulated provider. Compare calls, including denied, unavailable, cached and repeated requests, to the fixture script. Exercise panel restart and independent close. Check for synthetic credential and provider markers on disk and both output streams.
- Through the public CLI, check the complete stored content, independent checksums, trusted pin mismatch, altered and missing objects, reordered and incomplete chains, unsafe storage, escaped terminal text, legacy records, source attribution, nonpassing missing evidence and deterministic batch equivalence. Keep formal replay checks intact.
- Reread the register entries for completion, session, coverage, multi-token redaction and interrupted journals, TICKET-128 notes and the review evidence architecture. The common reader will verify recorded call pairs separately from reported role completion.

## Phase 3 — Implement

- Added the private Python recorder in `integrations/inventory/observability.py`, loaded under isolated Python in the host and guest and pinned by staging. The host binds consent to the retention notice, records model inputs before transport, normalizes validated replies and records actual opinion calls. The VM retains its own records and exposes their pins. An external reading stays explicitly unverified beyond the observed boundary.
- Added the native fixture writer in `integrations/omp/observability.ts` to the release inventory. The controller and simulated provider bind each panel command, role, completion and structured yield to one chronological stream. Existing state and permission checks remain authoritative.
- Added `integrations/project/analysis/review.py` with verify, report and score commands. This is the shared reader for both hosts. It leaves engagement code alone. Tests extend the installed OMP and inventory scenarios and include the guest harness and corrupted-copy CLI checks.
- Initial development evidence includes a green `just check` (14 static checks) and public inventory and OMP simulations. The installed OMP stops a repetitive answer with a thinking-loop interrupt. The record retained the full accepted text and subsequent refusal. A varied 39 KB response exercised a successful readback. The local PostgreSQL 16 client tools and ChromeDriver were located. A new disposable database on loopback passed pipeline doctor.
- Design conformance follows the approved review-only scope. One manifest indexes the per-agent records so concurrent calls have a single order. A new run starts for each resume and close command with the same task digest. Calls rejected before any body is accepted retain only their local reason. No new service, production install, live request or target operation.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Rechecking a guest observation creates another receipt. Earlier logic kept only the first. | High | Bind ordered references from each observation. A missing reference prevents a passing inventory score. Exercise a simulated guest service and a copy with missing references. |
| 2 | Correctness | A scripted result could appear before local publication finished. | Medium | Buffer the scripted answer until sealing. Preserve a failed specialist's structured unavailable reply after sealing. Interactive OMP owns its live rendering. |
| 3 | Correctness | Local rendering limits can reject a validated, reassembled completion. | Medium | Record the permitted result before rendering. Keep the response ceiling and track the terminal host outcome separately. |
| 4 | Privacy | Raw child output could enter a temporary file before filtering. | High | Drain a bounded pipe in memory under the original deadline and retain process group cleanup. Exercise the independent reader with a marked control field. |
| 5 | Privacy | Multiple cookie fields, quoted data and secret fragments needed consistent handling. | High | Reassemble split completions, remove control fields, redact known tokens and credential fields, whole sensitive headers and private paths. Scan the resulting files and terminal streams. |
| 6 | Privacy | A decline could copy earlier replies. Free-form manifest models could reach display. | Medium | Keep new offline conversation bodies and previous opinion text out of the record. Validate model syntax by profile before display. |
| 7 | Data integrity | A role could be credited from summary text alone. | High | Bind eligible prior results at open. Reconcile fresh tool calls with enclosed assignments, model completions and selected roles. Reject false reuse and a coherent changed assignment. |
| 8 | Data integrity | Panel and guest scoring needed evidence of each handoff. | High | Require matching structured tool arguments, assignment, result and role. Confirm guest step order, subject, citation, revision and final outcome. Treat a yield request as an attempt until the child returns a validated result. |
| 9 | Data integrity | The Node writer could seal with pending calls. A backwards clock step could invalidate an honest run. | Medium | Track pending operations in both hosts and clamp timestamps in ordinal order. Check interrupted runs separately and score the negative panel fixtures. |
| 10 | Simplification | The evaluator mixed profile rules. Decimal payloads were unnecessarily excluded. | Medium | Separate profile checks, accept finite JSON decimals only for content, and validate count and citation types before attribution. Keep count criteria distinct from ordinary text. |

Independent correctness, privacy and integrity reviewers inspected the scoped changes. The integrity reviewer and lead also reviewed simplification. The lead reran both public suites with the fixes. Initial replay caught a misplaced completion return and a later regression that hid the structured unavailable reply. Both were corrected with the original assertions intact. Updated both guides, the schema reference and security boundaries. The TypeScript release list pins the new writer. No gate changes or installed client modifications.

## Phase 4 — Validate

- In a disposable profile with the fixture guest and simulated provider, used the real pinned OMP through `python3 -I integrations/inventory/test_provider.py --fixture --share "$approval" --request-limit 5 --require-review --ask "Do the build and audit records support this release?"` with scenario `both`. The approval came from that profile's status. Expected two fresh assignments, five model calls, two opinion calls and no release approval.
- Observed exactly five fixture requests, BUILD and AUDIT returned, no release approval. Ran `python3 -I integrations/project/analysis/review.py` with `verify`, `report` and `score` separately against that run and its printed digest via `--pin`. The timeline had 20 events and both opinions. The pinned v2 scorecard passed with five model calls, two tool calls, zero refused, both roles covered, and package count and citation classified as given.
- `python3 -I -u integrations/inventory/test_provider.py "$OMP_BIN"` passed simulated guest protocol, consent, private state, provider failures, marker exclusions, recovery, reuse, comparison, wrong pins and damaged copies. `node integrations/omp/test.ts "$OMP_BIN" "$CARGO_TARGET_DIR/debug/scorchkit"` passed installation, concurrent panel, interruption, resume, failed and successful structured returns and pinned CLOSE.
- The configured delivery command is `just validate` with an isolated PostgreSQL 16 instance on loopback, pinned OMP, canonical executable scratch and local browser tools. Its exit and current receipt are required for the phase transition. No waivers. No live model, guest deployment or installed command switch.

- First DIFF run returned 19 passes, 2 failures and no skips. Gates 17 and 18 found ChromeDriver on PATH, but the Rustal console driver selector requires its own explicit location on this host. Set `SCORCHKIT_CHROMEDRIVER` to the same matching installed executable. Both `node tests/rustal_console_ui.mjs browser` and `node tests/rustal_console_ui.mjs render` then passed. Repeat the unmodified DIFF gate with that setting.

## Phase 5 — Complete

- The pre-archive `just validate` DIFF rerun passed all 21 checks with zero failures and zero skips. Line coverage was 64.37%. The pipeline verified the matching receipt before starting completion.
- Updated the guide for review records, both host guides, security policy, changelog and knowledge register. Submitted AAR-129 with an effectiveness score of 4. Recorded the coverage and publication lessons in both places.
- Archive through `bash bin/pipeline.sh pass complete`. Rerun the full DIFF delivery command and confirm its receipt after the move. No commit or publication requested.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Incorrect credit for an unmatched role | Summary was trusted on its own | Reconcile the initial roster, calls and replies | PR-scorchkit-review-cache-credit-001 |
| 2 | Lost unavailable reply | Output was buffered only for success | Publish both scripted outcomes after sealing | PR-scorchkit-review-publication-001 |
