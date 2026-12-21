---
title: INTAKE-omp-review-recovery
status: promoted
created: 2026-12-20
ticket: TICKET-087
pipeline_spec: docs/planning/pipeline/completed/omp-review-recovery.spec.md
---

# Recover the live OMP workflow for defensive review

The [local rollout and trial results](../../guide/omp-inventory.md) document
the outcome. For local installation acceptance, the operator chose a fresh
home on the existing macOS account. A separate OS login was not tested.

## Problem or opportunity

The operator wants to open OMP, give a goal in ordinary language and return to
the same work later. Previous milestones proved separate pieces of that experience.
Neither installed Mac launcher gives DeepSeek a live ScorchKit review session.
Start by proving that one ordinary OMP conversation can answer a question
about the right project. Keep the Rust engine and existing records intact.

| At revision `83e41b4` | What to keep | What remains unproven |
|---|---|---|
| [ARTEX decisions](../../architecture/artex-clean-room-port.md#concept-disposition) and [inventory review](../../guide/managed-review.md) | Rust records goals, observations, citations, decisions and gaps. The inventory review supports detours and reopening. | The ledger does not run agents. Each live role still needs a defined job and an observed outcome. |
| [OMP rehearsal](../../guide/omp-rehearsal.md) and [handoffs](../../guide/specialist-review.md) | Real child sessions, partial progress, reassignment history and independent closing review. | The rehearsal supplied simulated replies. The [callback trial](../../guide/host-callback-trial.md) observed Codex events. Neither proves live OMP delegation. |
| [Installed reader](../../guide/reader.md) and [installer](../../guide/reader-install.md) | Keep existing reports, import history, standalone reading and rollback. | On this Mac the reader owns both command names. The earlier chat launcher also excludes project context and skills. Restoring only that launcher would leave the problem open. |
| [Linux guest](../../guide/development.md#run-checks-in-the-scorchkit-linux-vm) | Reuse the existing guest if it passes inspection. | Its documented job is build and validation. Its current software and readiness for daily use have not been verified. |

Two changes affect compatibility. Commit `f95e821` retired operations from the
[general MCP catalog](../../architecture/mcp.md#tools). Commit `8d015c1`
replaced the Daybreak-specific skill with an [offline review skill](../../../.agents/skills/scorchkit-saved-review/SKILL.md).
Keep the offline skill for imports. Verify independent Codex interpretation
separately. A whole-repository rollback would also discard later review fixes.

The baseline on 20 December was 35 ledger tests, 72 CLI review checks and
two managed inventory tests against disposable PostgreSQL. All 109 passed.
Keep these as regression evidence. Measure live acceptance separately.

## Proposed outcome

After one-time setup, open a fresh terminal in the review workspace and type
`omp`. Ask **“What does this release inventory establish, and what is still
unproven?”** The Blackfrost DeepSeek manager identifies the project and revision,
obtains a fresh local inventory result, gets an independent interpretation and
returns a cited answer. The operator supplies the goal. The system already knows
the review procedure. Exit, restart and ask **“Where did we leave off?”**

The first complete task is a passive review of a real project lockfile.
The next is a review of an already produced build report and its provenance.
Both must work without a pasted briefing, manually relayed replies, sample
selection or a developer running commands in another terminal.

## Who does what

| Participant | Job and repeatable decision |
|---|---|
| DeepSeek manager in OMP | Read the current question and open work. Ask the applicable reviewers for an interpretation. Reconcile their citations and disagreements. Report the answer or the specific missing evidence. Stop when no new evidence is available. |
| DeepSeek review agents | Each skill names one question, the material it may read, the required citation and its stopping condition. For example, BUILD checks release identity and AUDIT checks attribution in an existing record. Each returns an observation with a source, a disagreement or a gap. A follow-up must say what changed. |
| Codex with Daybreak | Independently interpret approved output on request. Identify unsupported claims and missing evidence. Keep that opinion separate and show whether it was received. Ordinary work continues if Codex is absent. |
| ScorchKit | Own the inventory count, evidence identities, accepted transitions and history. Preserve original records alongside model opinions. A model cannot certify the release. |
| Operator | Choose the project and objective, decide which material can be shared, and review unresolved decisions. |

## Delivery order

Use one implementation ticket at a time. Each increment ends with a test
the operator can observe. A failed test stays open under its original name.

### 1. Make the first live answer work

Record which commands run on the Mac and guest, the installed versions, project
bindings and the recovery path. Preserve the current installation while testing
in a clean review workspace. Use OMP's own conversation, project context and
skills. Start with a real DeepSeek reply about an approved project record.
In the candidate installation, keep the saved reader under a separate name
and the simulator in tests. Leave the daily commands untouched until step 4.

**Exit test.** On two fresh starts the operator can ask differently worded questions
about the selected review and see which model answered. With provider access
unavailable the session identifies the missing connection. It never displays
a sample answer as a live reply. Confirm the old reports still open.

### 2. Prove one complete review on the Linux VM

Use the VM as the proposed home for the review service, PostgreSQL and OMP
workspace. Verify the existing guest before deciding whether a separate review
environment is needed. Identify the actual ScorchKit build, available inventory
readers, import-only formats and missing dependencies. Keep project data
separate from disposable build and test databases.

Use the [existing inventory workflow](../../guide/managed-review.md#let-an-agent-conduct-the-review)
to select, collect, evaluate and decide. A missing record creates a gap. A changed
question gets a separate review. Read the committed revision after restart.
Show the source of each count and distinguish a local observation from an imported report.

**Exit test.** Start from a fresh VM login. Complete the lockfile check below,
restart the VM and recover its citation. Repeat with a second input. An unavailable
database or incorrect revision must be visible before the answer is treated as current.

### 3. Prove live specialist work and recovery

Use existing reviewer skills where their questions fit. For the same approved
build record, ask BUILD to check release identity and AUDIT to check attribution.
Keep DeepSeek as manager. Support another approved reviewer model by role and
record which model the provider reports for each reading.

Verify OMP's own hooks on the installed version. A child finish records that
reviewer's status. A parent interruption preserves the question, source revision,
returned citations and outstanding work. ScorchKit validates each transition.
The [existing handoff rules](../../guide/specialist-review.md) govern incomplete
work. Keep inventory decisions and panel opinions distinct.

**Exit test.** Interrupt one reviewer after the other returns. Restart OMP.
Only the unfinished assignment remains pending. Prove that a child exit without
a usable reply stays unresolved, an old revision cannot supply a current answer,
and the first review is still available. Demonstrate a second model in a separate
run before claiming multi-model support.

### 4. Verify independent interpretation and switch daily use

Compare the original output with a separate Codex/Daybreak reading of the
approved summary. Preserve disagreements, missing replies and the unchanged
source. Repeat without Codex. Use a clean account with only the normal setup
instructions. Check the actual launch commands again.

**Exit test.** Complete both tasks, reopen them after restart and identify
who said what. Verify that switching back preserves projects and history.
Then make `omp` open normal OMP and `scorchkit` identify the intended engine
in the review environment. Confirm both in a new login. Keep the reader
available for existing records and update the startup guides.

## Independent acceptance check

Use [the project lockfile](../../../Cargo.lock) at commit
`83e41b4707ae3ac7098d053cf28e6194e668cdb5` for the initial comparison.
Its SHA-256 is `b1d61a238825e212476741dd3b0ee8cfbace082dc8a931cdff4f8edba696835f`.

1. A local tally of the file gives **606 package entries**. Verify that the
   [Rust inventory reader](../../../src/team/service/reviews/inventory.rs)
   returns that count and its citation for those bytes in the live session.
2. A separate tally gives **563 distinct names**. Thirty-five names occur
   at multiple versions, accounting for **43 additional entries**. Supply the
   distinct-name tally as a separate, attributed observation. Ask the reviewer
   to explain the difference. Neither count proves what shipped in a release.
3. Choose a different lockfile after installation.
   Compare its answer and citation with a fresh independent count. Keep expected
   answers out of prompts, skills and program logic.
4. For the build report, withhold the link to the release revision. The correct
   result is an explicit gap. Supply the missing record and verify that the new
   decision retains the earlier one.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When OMP opens the review workspace, the host shall identify the current project, revision and manager without a briefing. | Start from two fresh terminals and compare against the selected project. |
| REQ-002 | When the configured provider is unavailable, the host shall report the interruption. | Observe the unavailable state and zero simulated replies in the live session. |
| REQ-003 | When the manager requests a lockfile count, ScorchKit shall return the observation bound to the selected input. | For each file, compare the cited count with an independent count of its package entries. |
| REQ-004 | When a specialist responds, the host shall attribute the interpretation to its session, reported model and source revision. | Compare the two live child records with the report, including a different reviewer model. |
| REQ-005 | When a partial review resumes, the host shall preserve completed work. | Interrupt one reviewer and compare the earlier citation and assignment history after restart. |
| REQ-006 | When an independent reading disagrees, ScorchKit shall retain the original evidence unchanged. | Compare the source digest before and after a disputed reading. |
| REQ-007 | When the operator switches back to the prior installation, saved projects shall remain readable. | Reopen an existing review and compare its revision and evidence digest. |

## Scope notes

- Scope covers defensive inventory, build provenance and interpretation of existing
  records. Preserve engagement enforcement, redaction, evidence integrity and
  provider consent. Keep provider-specific behavior outside the Rust core.
- This plan excludes offensive automation, new scanner execution paths, removing
  authorization controls and changes to customer environments.
- Use [the repository pipeline](../../../CONSTITUTION.md) for each implementation.
  Run `just check` during development and `just validate` before and after archival.
  Verify the final receipt. Record sanitized live results separately by build,
  platform, input digest, requested and observed models, role outcomes and restart
  result. An unobserved live test remains open even when CI passes.
