# Review foundation backlog

**Synthetic review complete · Product evidence separate · 17 December 2026**

The [roadmap](ROADMAP.md#milestones-in-order)
defines the order. This backlog defines the acceptance checks. The
[research register](../research/source-register.md) preserves all 33 source
decisions. Following a source link here opens the evidence for that choice.

Use invented records and disposable local fixtures throughout. Keep the existing
manager, four [specialists](../guide/specialist-review.md) and independent closing
reviewer. Build on the existing CLI, ledger, verification rules and stop hook.
An item that already works needs a reproducible integration check and a recorded
result. Write original ScorchKit code for uncovered behavior. No upstream code,
schemas, prompts or orchestration are part of the plan.

Open one [implementation ticket](tickets/INDEX.md) at a time. The work log
links to the commands and evidence for each item. The Git base can be shared
by several tickets in an uncommitted checkout. Each delivery receipt identifies
the specific tested worktree.

## Work log

| Item | Implementation and evidence | Operator guide |
|---|---|---|
| 1A | [052 · Saved review reconciliation](knowledge/aar/AAR-052-replay-coverage.md) | [Compare replay with coverage](../guide/saved-findings.md#compare-replay-with-coverage) |
| 1B–1D | [053 · Producers, sources and signed checks](knowledge/aar/AAR-053-evidence-provenance.md) | [Pin producer measurements](../guide/control-reviews.md#pin-producer-measurements) · [Design sources](../architecture/review-evidence.md) |
| 2A–2C | [054 · Specialist handoffs](knowledge/aar/AAR-054-specialist-handoffs.md) | [Resume and reassign a round](../guide/specialist-review.md#resume-an-interrupted-round) |
| 3A–3B | [055 · Repair evidence](knowledge/aar/AAR-055-repair-scope.md) | [Verify part of a repair](../guide/control-reviews.md#verify-part-of-a-repair) |
| 3C–3D | [056 · Private context](knowledge/aar/AAR-056-private-review-context.md) | [Redaction, retention and advisory context](../guide/private-review-context.md) |
| 4A–4C | [057 · Host readiness](knowledge/aar/AAR-057-host-readiness.md) | [Check a release](../guide/host-readiness.md) · [Boundary ownership and source](../architecture/host-readiness.md) |
| 5A–5B | [058 · Standalone decisions](knowledge/aar/AAR-058-standalone-decisions.md) | [Guardana and AgentShield results](../research/standalone-decisions.md) |
| 6 | [059 · Foundation rehearsal](knowledge/aar/AAR-059-foundation-rehearsal.md) | [Results and reproduction](../guide/foundation-rehearsal.md) |

## 1. Evidence and replay

**Owner** — Evidence maintainer with an independent test issuer. Establish what
each result can prove before asking specialists to interpret it.

| Item | Work | Required demonstration |
|---|---|---|
| 1A · [RAPTOR](../research/code-audit.md#gadievronraptor) | Report whether the original decisions replayed and which questions remain unresolved as separate results. Track expected, received and accepted inputs per case. | Replay the [saved example](../../tests/fixtures/reviews/checked.json) twice. Both decisions agree across runs and the open context request survives. Removing an expected input cannot produce a complete assessment. |
| 1B · [Microsoft incident report](../research/frameworks-and-models.md#microsoft-threat-intelligence) | Bind producer, executable and rule identities to retained evidence. Reuse existing digest and approval checks. | Substitute harmless bytes with the same display version. Reject the substitution. A revocation identifies affected records while preserving the historical observation. |
| 1C · [CSA ARTEX analysis](../research/frameworks-and-models.md#cloud-security-alliance-artex-research-note) | Preserve the original observation across summaries, exports and handoffs. Separate observation count from reviewer count. | Two specialists cite one artifact. The report shows two opinions, one observation and no additional independent verification. |
| 1D · Signed fixture evidence | Give the test issuer a separate test identity. Exercise the [existing verifier](../guide/control-reviews.md#evaluate-saved-control-results) against a pinned synthetic plan. | Accept only the expected issuer, revision, case set and artifact. Show a changed digest, wrong issuer, foreign revision and absent signature remaining rejected or unresolved. No product credentials. |

**Observed baseline · 17 December 2026** — Running the
[saved example](../guide/saved-findings.md#try-a-complete-example) with JSON
output and reopening with the returned head produced byte-identical reports.
One case was `check_passed`, one was `needs_context` and overall coverage
remained unknown. Removing one of the two expected items correctly rejected
the export. These observations describe the synthetic example only.

**First ticket boundary** — Preserve those behaviors and the current input
format. Expose the comparison between expected, received and accepted evidence
alongside the replay result, so an operator can see what remains open without
recounting cases. Verify the public summary against the saved records. Keep
producer trust and agent dispatch outside that ticket.

## 2. Manager and specialist handoffs

**Owner** — Review coordinator. Use the identities from milestone 1. Keep the
host responsible for assigning a session and the CLI responsible for checking
the saved response. A Stop event records state and grants no further work.

| Item | Work | Required demonstration |
|---|---|---|
| 2A · [Strix](../research/frameworks-and-models.md#usestrixstrix) | Reconcile assigned roles, returned opinions and accepted evidence separately. Explain missing, interrupted, failed and budget-limited work. | End a round after two of four returns. On restart retain both, list the other two and prevent a closing summary from hiding the gap. |
| 2B · [Cloudflare](../research/code-audit.md#cloudflaresecurity-audit-skill) | Retain the reason for reassignment, the original interpretation and its successor. Keep superseded replies outside the current tally. | Reassign a disputed session review. Both opinions and their evidence remain attributable. A stale response cannot satisfy the replacement assignment. |
| 2C · [Open Kritt](../research/code-audit.md#kritt-aiopen-kritt) | Distinguish missing source pages from incomplete reviewer work in every private handoff. | Reject an incomplete import. With all pages present and one missing reviewer, preserve the source count and show the outstanding role in every supported report format. |

## 3. Fix decisions, privacy and advisory context

**Owner** — Verification and reporting maintainers. Use the history from
milestone 2. Keep the independent verifier separate from the change author.

| Item | Work | Required demonstration |
|---|---|---|
| 3A · [VulnHunter](../research/code-audit.md#nealbridgesvulnhunter) | Distinguish the claimed repair, checks performed and remaining scope. | For a two-part claim with one independent check, show only the verified part. A later conflicting observation reopens the affected decision. |
| 3B · [OpenHunterAI](../research/frameworks-and-models.md#lumoslab-innovationopenhunterai) | Keep the original scope, exclusions and report immutable. Link dated fix and retest records to the affected revision. | Compare the original bytes before and after a new receipt. A foreign revision cannot change current status. Show the remaining exclusions. |
| 3C · [RedAmon](../research/frameworks-and-models.md#samugit83redamon) | Enforce consistent redaction across private exports. Check retention decisions with an incomplete inventory. | Seed harmless Unicode markers and local paths. Redact twice with the same safe output. A partial inventory or active review prevents deletion and explains the pause. Use a dry run on fixtures. |
| 3D · [CVE MCP Server](../research/specialized-tools.md#mukul975cve-mcp-server) | Attach dated, locally supplied advisory context to already matched synthetic packages. Preserve source, digest and date. | Compare two snapshots. Explain priority changes without altering severity, applicability or fix status. Missing or stale context stays unknown. Reproduce the earlier view without network access. |

## 4. Host and skill readiness

**Owner** — Host maintainer. Qualify the packaged workflows and repository
skills as separate sets. Check the [published catalog](../architecture/mcp.md#tools)
and the dedicated managed session independently.

| Item | Work | Required demonstration |
|---|---|---|
| 4A · [ECC](../research/agent-safety.md#affaan-mecc) | Map each skill step to its actual operation, transport and authority. Update or retire stale instructions. | One supported read works. A retired operation and a managed-only operation on the general transport stop before dispatch. No fallback to another tool. |
| 4B · [OrbitCurve](../research/specialized-tools.md#orbitcurvefirmware-reverse-engineering) | Compare expected skills and digests with what a fresh host actually discovers. | On a second clean host, identify a missing skill and reject a changed one. Restore the reviewed manifest and reproduce the assignment and trusted Stop checkpoint. |
| 4C · [OWASP MCP Taxonomy](../research/agent-safety.md#owaspmcp-taxonomy) | Assign responsibility for host, client, transport, server and backend checks. Use original descriptions and versioned references. | Map an allowed read, denied action and unknown operation to the enforcing boundary and test result. A client name or taxonomy label cannot grant access. |

## 5. Standalone tool decisions

**Decision** — [Both comparisons are complete](../research/standalone-decisions.md).
Exclude both readers from this deployment. Guardana identified timing errors
on an invented stream that the host cannot supply. AgentShield missed the
release discrepancies. Use the native Stop, inventory and effective host
checks. No optional adapter is pending.

**Owner** — Tool maintainer and independent reviewer. A standalone program
remains separately distributed. If admitted,
install its reviewed release in an isolated environment and use a bounded adapter
for its one task. Keep the base functional with the program absent.

| Candidate | Baseline and comparison | Decision evidence |
|---|---|---|
| 5A · [Guardana](../research/agent-safety.md#guardanaguardana) | Compare native stop and coverage records with an offline, sanitized trace. Extend the [seven cases](../research/guardana-trial.md) with missing instrumentation and ordered authorization records. | Identify a new, reproducible observation without storing private arguments. A missing end promise, count mismatch or skipped dimension cannot certify completion. |
| 5B · [AgentShield under ECC](../research/agent-safety.md#agentshield) | Compare the milestone 4 inventory with static reports on synthetic host directories. Repeat the [six cases](../research/agentshield-trial.md) with an unsupported format and a missing expected file. | Identify an actionable configuration discrepancy the native check misses. Zero files, an unsupported format or a numerical score cannot establish host readiness. |

Record the version, verified publisher and dependency identities, permissions,
license review, wall time, output size, failures, cleanup and baseline difference
for each. Test timeouts, malformed output and missing executables. Follow the
[tool policy](ROADMAP.md#tool-and-design-policy) and [security policy](../../SECURITY.md).

**Admit** only with a distinct result and verified limits. If admitted, deliver
and validate its optional adapter before milestone 6. **Exclude** with a recorded
reason if it is redundant, unsafe or unverifiable. An unresolved trial blocks
the rehearsal. An explicit exclusion leaves the native check in place. Neither
program can issue an independent control verdict.

## 6. Foundation rehearsal

**Owner** — ScorchKit release maintainer and separate fixture verifier.
The [redacted report](../guide/foundation-rehearsal.md) records the test
revision, responsible roles, outcomes and limits. All inputs were synthetic.

- [x] Reconciled the [closed work and receipts](../guide/foundation-rehearsal.md#evidence-behind-the-checklist) for 1A–4C, including ten design improvements and three reference checks.
- [x] Recorded [both exclusions](../research/standalone-decisions.md) and ran the review without either program. No adapter was admitted.
- [x] Pinned a revision and two saved records on disposable hosts. Four specialists responded, a fifth reviewer summarized and the trusted Stop replayed after restart. The [counts and gaps](../guide/foundation-rehearsal.md#what-the-manager-saw) matched.
- [x] Preserved the original report and replayed the [two-part retest](../../tests/cli/controls/repairs.rs). A contradictory result reopened one part.
- [x] Checked missing pages, stale replies, duplicate observations, an untrusted signature and an interrupted closing review. The [negative results](../guide/foundation-rehearsal.md#what-was-rejected) identify each rejection or gap.
- [x] Retained the report and replay identities. Reconciled the closing reviewer's history statement against the saved record on both hosts.

**Delivery condition** — The checklist covers the exercise. Require a passing
post-archive `just validate` and a matching `bash bin/pipeline.sh receipt`
on the tested worktree as well. Store the receipt beside the retained report.
Only then proceed to the [Lotline phase](ROADMAP.md#after-the-foundation).
Product security still requires independent product evidence.

## Deferred candidates

These nine entries have **no prerequisite role**. Reopen one only when the
named evidence appears. Capture the baseline, decide whether a narrower native
change would solve it and open a separate scoped ticket before any trial.

| Candidate | Trigger to reconsider | First comparison |
|---|---|---|
| [Loophalt](../research/agent-safety.md#loophaltloophalt) | A required PHP file type is missed by current inventory. | Measure file inclusion, skips and errors on synthetic templates. |
| [Codex Security SDK](../research/code-audit.md#openaicodex-security) | Timed reviews show repeated duplicate triage. | Check grouping against a human answer key, including uncertain pairs. |
| [Flawrence](../research/code-audit.md#mschwarzlflawrence) | A restart still loses pending work after milestone 2. | Interrupt after two replies and compare recovered assignments without transcript storage. |
| [Mantis](../research/code-audit.md#googlemantis) | The host still counts distributing a record as reviewing it. | Share one artifact, collect one reply and reconcile the outstanding role. |
| [Humanbound](../research/agent-safety.md#humanboundhumanbound) | A separate agent product needs behavior evaluation and has approved data handling. | Distinguish interrupted evaluation from a failed control using invented records. |
| [OpenShell](../research/agent-safety.md#nvidiaopenshell) | A required host cannot meet isolation needs with the current profile. | Compare denied effects and recovery in a disposable environment. |
| [pktz](../research/specialized-tools.md#immanuwellpktz) | An isolated Linux lab needs process attribution missing from current logs. | Compare synthetic loopback events to an independent log and report missed events. |
| [Apex Flash](../research/frameworks-and-models.md#cantina-apex-flash) | The current model repeatedly makes unsupported closure decisions. | Score blinded defensive records for false closure, abstention, time and cost. |
| [Confidential inference and ACK](../research/frameworks-and-models.md#confidential-inference-and-ack) | A documented hosting requirement cannot be met locally. | Check route identity, retention and denial on verification failure before considering service use. |

## Excluded from the build

The remaining ten decisions are closed for this scope. The linked assessments
record the reasons. No installation, integration or follow-up is planned.

- Workflow and maintenance limits — [Claude BugHunter](../research/code-audit.md#elementalsoulsclaude-bughunter) and [Vetto](../research/agent-safety.md#shledervetto).
- Unsuitable execution boundaries — [RCEKit](../research/frameworks-and-models.md#kabiri-labsrcekit), [Sn1per](../research/frameworks-and-models.md#1n3sn1per), [REA](../research/specialized-tools.md#morlutorea) and [x64dbg MCP Server](../research/specialized-tools.md#duty1gx64dbg-mcp-server).
- Unneeded data or specialist domains — [PoC Index](../research/specialized-tools.md#0xmarciopocindex), [PRISM](../research/specialized-tools.md#novacode37prism-platform), [Disrobe](../research/specialized-tools.md#1-3-7disrobe) and [RF Swift](../research/specialized-tools.md#penthertzrf-swift).
