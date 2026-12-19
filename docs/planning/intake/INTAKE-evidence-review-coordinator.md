---
title: INTAKE-evidence-review-coordinator
status: candidate
created: 2026-12-16
ticket:
pipeline_spec:
---

# Choose and close evidence reviews with deterministic rules and bounded agent sessions

> This proposal predates the [OMP panel](../../guide/omp.md). The current
> integration supports synthetic review only. Proposed features below
> describe separate engine or host work.

## Delivery order

Tickets 041–047 cover the seven offline steps below. See the
[operator guide](../../guide/control-reviews.md) for commands and examples
and the [ticket queue](../tickets/INDEX.md) for current status. The session
ideas later in this proposal remain outside this delivery sequence.
Stop events record progress only.

| Order | Work | Expected result |
|---|---|---|
| 1 | TICKET-041 · Define control goals | A fixed list of questions and proof requirements. |
| 2 | [Match evidence to questions](INTAKE-review-input-coverage.md) | For each required question, display the input type, digest, compatible reader and reason for accepting or declining the supplied record. |
| 3 | [Evaluate recorded control results](INTAKE-review-control-evidence.md) | Compare saved, structured test results to the exact policy criteria. |
| 4 | [Keep reviewer opinions separate](INTAKE-review-specialist-notes.md) | Retain attributed review notes from inventory, policy and verification specialists. |
| 5 | [Preserve progress on stop](INTAKE-review-stop-records.md) | Capture end-of-review, interruption and timeout notices as auditable checkpoints. |
| 6 | [Check remediation evidence independently](INTAKE-review-fix-independence.md) | Add a separate verification decision for an existing case, changed revision and independently authenticated result. |
| 7 | [Publish a local evidence map](INTAKE-review-coverage-report.md) | Produce a private, self-contained report and equivalent JSON. |

## Problem or opportunity

The [managed review](../../guide/managed-review.md) answers one inventory
question. The [offline CLI](../../guide/saved-findings.md) reviews saved
observations separately. Today an operator chooses which questions to ask
and when to stop. Two agents can receive the same project and choose
different work, or end the conversation with a required question still open.

## Proposed outcome

Before any specialist starts, show the operator the project, intended
behavior, exact revision, supplied evidence, required questions, selected
modules, omissions with reasons, budgets and completion criteria. Save
the rule version and input digests. Replaying that decision with the same
inputs, policy and catalog must select the same work regardless of model.

### Who decides

- **ScorchKit** owns the rules, permissions, accepted evidence and final
  outcome. Implement these decisions in the engine and expose them through
  the ordinary review interface. Skills explain modules. They cannot add
  permissions, invent a new module or waive a missing result.
- **Manager** is a host role. A GPT-6.x Astra session is one candidate.
  It summarizes the project's stated purpose, flags ambiguity, explains the
  selected reviews and reconciles disagreements for the operator. Its text
  cannot advance the ledger.
- **Specialists** receive one question and the necessary retained records
  through separate sessions. An inventory reviewer, a finding reviewer and
  an independent evidence reviewer have distinct assignments. No shell,
  credentials, live target access or arbitrary tool invocation. Prefer host
  sessions to terminal automation. A terminal may display progress.

### How a project gets its reviews

The first version accepts retained inputs only. The operator selects a
purpose. The required questions belong to that purpose before inputs are
examined. A missing input cannot silently remove a required question.
Apply every matching row in order, with one child review per distinct
question, artifact and module. Preserve separate file identities.

| Loop | Decision from the supplied records | Completion condition |
|---|---|---|
| 1. Context | Establish what the product does, its owner, review purpose, engagement and expected revision. Record whether source is available. | An operator confirms the scope. Ambiguous or inconsistent identity stops selection. |
| 2. Inventory | With source, match supplied Cargo and npm lockfiles to `cargo_lock` and `npm_lock`. With or without source, accept retained CycloneDX or SPDX documents for their own inventory questions. | Each supported input has an observed count and citation tied to its digest. An SBOM cannot satisfy a source-specific requirement. |
| 3. Findings | Match a complete, scoped Daybreak projection to the offline reader. Preserve original status and evidence references. | Each supplied case has a recorded disposition or explicit outstanding question. An empty page answers only how many records were supplied. |
| 4. Remediation review | For a claimed change, compare the case, fix revision, check result, receipt and independent evidence. | Report the supplied result separately from independent verification. A superseding failure reopens the case. |
| 5. Reconciliation | Compare required questions with accepted results and unresolved disagreements. | Publish the supported conclusions and every outstanding gap. Return to a prior review only with new admissible evidence within its existing scope. |

If only a URL is available, record the missing inputs and stop. Do not
contact it. If a tool is installed but its evidence format has no supported
reader, report that limitation. An inventory from Syft or Trivy is matched
by its actual format. An existing Semgrep report needs a separately
reviewed reader. Never infer tool execution from a filename or installation.

### What happens when a session stops

The proposed host adapter treats [child and parent stop events](https://developers.openai.com/codex/hooks/)
as requests to evaluate the current saved revision. Apply the same rules
without hooks on other hosts. The [OMP rehearsal](../../guide/omp-rehearsal.md) uses its own journal. The host can end a conversation at any time.
Only the engine can close a review. Recheck current permissions on every
transition, including after a restart.

| First applicable condition | Required decision |
|---|---|
| Duplicate event or stale revision | Return the prior decision or require a reread. Never create a second assignment. |
| Operator interrupted, authorization expired or budget exhausted | Stop immediately. Retain accepted progress and mark unfinished work interrupted. |
| A specialist stopped without citing a result already available to that session | Allow one request to supply the missing citation if time remains and the host has not already continued the turn. Otherwise record a gap. |
| An eligible saved record still needs review and a session is available | Assign the next question in the accepted plan once. Use the loop number, question identifier and artifact digest as the stable order. |
| Another reviewer still owns pending work | Wait for its result or deadline. Do not keep the manager talking to fill time. |
| All required criteria have accepted evidence | Close as achieved for the stated purpose. Show assessment coverage separately. |
| Required evidence is missing and no eligible review remains | Close as unmet with a precise list of missing inputs. No automatic retries. |

Require a finite deadline and a maximum number of child reviews before
opening. A stop callback must never turn untrusted report text into a new
instruction. A missing hook or crashed session leaves the last accepted
revision intact. On resume, expire abandoned work and show the gap.

### Knowledge graph and first demonstration

Reuse the [exploration ledger](../../architecture/exploration-ledger.md)
and canonical evidence references. Link each question to the reviewed
artifact, observation, finding if any, remediation revision and recorded
check. Keep human and model interpretations separate. A fresh review
does not erase a prior contradiction. Show the chain in both directions
so the operator can ask which conclusions depend on a replaced artifact.

Replay the retained Lotline case. Expect three distinct inventory reviews,
one empty Daybreak result and no remediation review. The three counts
can satisfy three inventory questions. The broader assessment remains
unexamined. Repeat with the source removed and one retained SBOM. Only
the SBOM inventory question can be answered from that input.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When equivalent inputs arrive in a different order, ScorchKit shall produce the same ordered decision record. | Replay a fixture in reverse order under two host profiles and compare the decisions. |
| REQ-002 | When only a URL is supplied, ScorchKit shall return an input gap without target contact. | Use a loopback fixture and observe zero requests. |
| REQ-003 | When a stop event repeats, ScorchKit shall apply its decision at most once. | Replay the callback across a restart and compare saved revisions and assignments. |
| REQ-004 | When the permitted citation reminder has been used, ScorchKit shall retain a missing citation as a gap. | Stop the same specialist twice without a citation. |
| REQ-005 | When a review is interrupted or exceeds its budget, ScorchKit shall stop issuing work. | Interrupt with pending work and separately exhaust each limit. Inspect the timeline. |
| REQ-006 | When a manager claims success without supporting evidence, ScorchKit shall retain unmet requirements. | Compare the Lotline replay with and without a simulated success message. |
| REQ-007 | When a saved check is contradicted, ScorchKit shall preserve both observations and the changed disposition. | Replay a passing and later failing fixture and follow both references in the report. |

## Scope notes

- In scope are deterministic selection, saved records, bounded review
  sessions, host stop events, evidence reconciliation and a replayable report.
- Outside scope are new scanners, network testing, credential testing,
  automated attacks, publication, personal host configuration changes and
  automatic changes to the product under review.
