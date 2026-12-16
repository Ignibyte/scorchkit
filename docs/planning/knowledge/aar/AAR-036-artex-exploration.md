---
aar: AAR-036-artex-exploration
ticket: TICKET-036
pipeline: artex-exploration
status: submitted
opened: 2026-12-04
submitted: 2026-12-15
effectiveness: 4
---

# AAR-036 — Clean-room ARTEX exploration ledger and porting architecture

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| `PR-scorchkit-policy-before-effects-001` | Exploration intents resemble executable work orders. | Yes; intents carry requirements but cannot execute or authorize anything. |
| `PR-scorchkit-proof-evidence-own-provenance-001` | Hypotheses and facts can cite scanner records and model analysis. | Yes; every citation is typed and model/host hints stay non-evidentiary. |
| `PR-scorchkit-correlation-work-budget-001` | A graph can create multiple independent fan-out and traversal costs. | Yes; node, edge, reference, coverage, dependency, and frontier limits are separate. |
| `PR-scorchkit-lifecycle-authority-monotonic-001` | A later planner round could mistake an earlier requirement inventory for authority. | Yes; the core has no execution handle and explicitly labels requirements as inert. |
| `PR-scorchkit-public-typed-canonical-redaction-001` | Public structs can bypass constructors after deserialization. | Yes; canonical compilation and independent ledger validation are both required. |
| `PR-scorchkit-workflow-gap-no-broad-substitution-001` | Missing coverage or blocked work could tempt a broader implicit scan. | Yes; gaps remain typed and no fallback executor exists. |
| AAR-016/017/029/030 | Existing pentest, workflow, lifecycle, and model contracts overlap ARTEX. | Yes; the port reuses them by identity rather than rebuilding weaker parallel systems. |
| `BaaRai/ARTEX@490b4e6` and `failsafe-security/artex@388b1a3` | The requested research needed current public source and fork-hardening context. | Yes; they established the clean-room concept matrix and exposed the AGPL boundary. |

## What happened

- Public ARTEX continuations were inspected source-only at pinned commits. The reusable gap was a
  provider-neutral exploration and coverage record, not ARTEX's general shell/agent runtime.
- ScorchKit gained an inert canonical exploration ledger with typed lineage, evidence-backed
  hypothesis history, exact negative coverage, and deterministic ready-frontier derivation.
- Adversarial inspection tightened duplicate, target, and expected-evidence boundaries before the
  workspace regression run.
- All workspace/all-feature tests passed with a disposable local PostgreSQL instance and canonical
  macOS temporary paths. Delivery was initially blocked by repository-wide advisory/toolchain drift, so
  the pipeline correctly stayed open in validation.
- Verified authenticated evidence reads across two independent project databases. Three
  distinct observations shared an evidence digest. The persistence plan now requires the
  selected observation and its source scan to survive review replay.
- Extended v1 validation to reject unknown input fields during decoding and compare a proposed
  review with its prior canonical hypothesis history. A new snapshot can be internally valid
  while changing the reason or proof that justified an earlier decision.

## Novel findings

- Canonical immutable planning snapshots can retain ARTEX-style investigative reasoning without
  importing an autonomous executor: requirement inventory, policy authorization, and proof remain
  separate contracts.
- A coverage row needs both an exact surface key and proof-qualified provenance. Risk-area-only
  rows or absent findings cannot support assurance across heterogeneous SAST/DAST work.
  Unicode lowercasing can expand a risk-area key. Check its final byte length before publication
  so a published snapshot also passes replay validation.
- Cross-host validation should treat duplicate set members as malformed input rather than silently
  normalize them away; silent deduplication hides lineage producer errors.
- macOS path aliases can make exact executable and canonical-root tests fail even when behavior is
  correct; delivery invocations need canonical temp and build roots.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| `BF-scorchkit-gate-advisory-clock-drift-001` | A previously delivered lock graph accumulated 55 newly published RustSec matches, preventing an unrelated feature from obtaining a DIFF receipt. | Fast-gate audit and deny lanes on 2026-12-04. In the isolated VM, first distinguish an upstream refresh failure from a dependency-policy failure. Check the upstream commit from the provisioning account, fast-forward clean caches, then run the offline tools against both lockfiles. Preserve the independent DIFF result. To run the ordinary audit with the worker offline, mirror both RustSec and the locked public registry entries. Cargo audit queries the registry for withdrawals even after it has loaded the advisory database. |
| `BF-scorchkit-empty-outcomes-001` | A runner published errors and populated the legacy skipped list, but its empty typed outcome list reported a successful run. | Inert inventory modules through both infrastructure and cloud runners. Compare events, per-module outcomes, summary and reopened JSON for success, missing prerequisites and failed work separately. |
| `BF-scorchkit-macos-temp-alias-test-drift-001` | Tests compared `/tmp` with `/private/tmp` or supplied noncanonical `/var` temporary roots, causing false failures on the delivery Mac. | Fast-gate all-feature lane. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| `PR-scorchkit-review-reference-secrets-001` | Reject a review identifier when the shared redactor would change it. | Colons can separate namespace components or introduce a credential value. Rewriting the identifier breaks its reference. |
| `PR-scorchkit-declared-review-goal-001` | Validate a declared goal directly in revision history. | Checking through dependent questions leaves a goal mutable before the first question exists. |
| `PR-scorchkit-exploration-requirements-never-grants-001` | Exploration intents may retain exact target, capability, and effect requirements, but the graph must contain no authorization result or executor and dispatch must reauthorize through the current engagement. | Planner state is context and cannot mint effect authority. |
| `PR-scorchkit-explicit-negative-coverage-001` | A clean or ruled-out coverage result must cite exact scanner-proof work; absent findings and model/host analysis cannot synthesize negative assurance. | Negative conclusions otherwise overstate what was tested. Compare declared coverage keys with the accepted parent so removing an unexamined surface cannot produce a complete review. |
| `PR-scorchkit-canonical-delivery-temp-roots-001` | On macOS delivery hosts, set temporary and Cargo build roots to their canonical `/private/...` form before exact-path tests. | `/tmp` and `/var` aliases can diverge from `current_exe` and canonical-path validation. |
| `PR-scorchkit-timestamp-replay-parity-001` | For a v1 timestamp migration, compare the old and new readers on offsets, fractional leap seconds and extended years. Read native PostgreSQL literals through both prepared and raw queries under a non-UTC session offset and verify archived encrypted objects against independently sealed v1 bytes. | UTC normalization, leap-second ordering and database microsecond precision each affect a different part of replay. Compare submicrosecond source dates on both sides of the PostgreSQL epoch against the actual bound parameter. Compare old and new writers using PostgreSQL’s binary timestamp output, including fractional leap seconds. Before removing the old driver feature, capture its signed wire microseconds from the server. Replay those fixed values in regression tests after removal. Pin the historical record IDs as well. Triage, model provenance and verification hash different representations of the same timestamp. Verify that only SQL NULL maps to an absent date, and evaluate suppression cutoffs at their original precision. A leap second and the following second can share a database microsecond. Read both deadlines back and check the earlier cutoff at the adjacent nanosecond. For cache records, capture the old manifest digest and compare signed whole-second ages. The original freshness check counted a recorded leap second according to the UTC time of day. SQL timestamp order can reverse two events across a leap second. Verify the saved sequence against every child row and require that sequence as a prefix on replay. For report durations compare both orders of a pair, including two leap seconds and a crossing at midnight, against the historical calculation. A compact UTC offset was valid in saved records and invalid in signed catalog dates and HAR imports. Check both readers and probe the signed validity interval at each adjacent nanosecond. For delivery clocks compare signed shifts into and out of a recorded leap second. Check exact legacy JSON in a fresh reader and exercise due and recovery cutoffs at the precision of the PostgreSQL index. Capture the old job writer’s committed document and audit JSONB in a disposable database. A fresh reader can compare every field and parent/revision link without relying on its own writer. At the same fractional base time, the old calendar can keep the fraction for a midnight expression and drop it for a leap-day expression. Record both and include formerly invalid syntax when qualifying a replacement. |
| `PR-scorchkit-review-evidence-ownership-001` | Bind durable evidence references to the selected observation, finding, scan and authenticated scope. Recheck the canonical document when reopening a review. Check all producer edges and the owning goal's statement when comparing revisions. | The same evidence digest recurs across scans and projects because its inputs omit collection time and ownership. A second producer edge can appear alongside a valid one. A goal ID can survive an edit that changes the meaning of an earlier decision. |
| `PR-scorchkit-reopen-new-citation-001` | Compare normalized typed proof references with every previous decision for that question before accepting a reopening. Run the same validation on restored documents. | A new reason or digest can otherwise make an old citation appear to justify a fresh decision. |
| `PR-scorchkit-review-document-fidelity-001` | On restore, check the separately stored schema and digest, recompute the review and compare the original JSON with its canonical serialization. | Empty lists and explicit nulls can deserialize to the same Rust value as absent fields. A JSON value comparison preserves this distinction across PostgreSQL object-key reordering. Check incoming JSON bytes before insertion because both JSONB and a generic JSON value can discard an earlier occurrence of a repeated field. For encrypted report transport, verify the object ID against the exact bytes before verifying the ledger identity. Identical bytes can be uploaded after expiry and cleanup, so a named revision also needs its own retention deadline if it uses a report as backing storage. Consume the original input before testing a restart. Build the revision from the retrieved snapshot, then read each saved version by its own ID and expire them independently. |
| `PR-scorchkit-review-normalized-redaction-001` | Redact on original line boundaries and again when normalization changes the text. Check the final lowercase risk key and the restored identity. | A synthetic credential survived folding into an ASCII assignment. A lowercase redaction marker also changed during a second pass through the compiler. |
| `PR-scorchkit-integration-profile-scope-001` | Record covered and total lines for each clean workspace run. Use cumulative profiles for planning only. | A report on one package missed workspace files. The same covered count on two fresh trees also produced different percentages because LLVM counted different totals. |
| `PR-scorchkit-guest-freshness-001` | Verify newly added test names and counts after copying changes to a warm guest. | A file edited during a guest build retained an older timestamp on transfer. Cargo reused a test executable containing only the earlier tests. Updated the affected entry point timestamps in the guest, rebuilt and verified the new names. |
| `PR-scorchkit-agent-functional-proof-001` | Exercise the changed public interface from an independent client and record the command, input, expectation and result. | In the VM, an authenticated HTTP client reopened a saved source review, submitted a different objective with a freshly computed digest, observed rejection, and reopened the original in the same session. |

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

The DIFF gate passed all 20 checks after the two lockfile updates and runner repair.
The separate coverage recipe and the delivery gate counted the same covered lines.
Earlier toolchain drift and the reporting defect delayed validation. Recalled policy, provenance, work-budget, redaction, and no-broad-substitution
rules already changed the plan from an ARTEX subsystem transplant into an inert clean-room domain
contract that reuses ScorchKit's authoritative execution and evidence seams.
