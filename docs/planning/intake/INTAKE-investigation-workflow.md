---
title: INTAKE-investigation-workflow
status: candidate
created: 2026-12-05
ticket:
pipeline_spec:
---

# Enforce the investigation review process and publish its local record

> This proposal predates the [OMP panel](../../guide/omp.md). The current
> integration supports synthetic review only. Proposed features below
> describe separate engine or host work.

## What a person should be able to see

Open an investigation on the machine running ScorchKit. Follow what the agent was asked,
what it actually did, which results it received, which conclusions those results support,
and what remains open. Stop the viewer and reopen the same record later. A transcript
alone cannot establish that an action occurred.

## Existing pieces

| Piece | What exists | Work to plan |
|---|---|---|
| Investigation ledger | The Rust library validates snapshots, question history, evidence references, coverage gaps, and eligible follow-ups. The team API can store and reopen an encrypted snapshot by object ID. | Make the current revision available to the agent by run ID and enforce transitions when work is requested. [Ledger](../../architecture/exploration-ledger.md) · [Named revisions](INTAKE-saved-review-revisions.md) |
| Results | ScorchKit has JSON and HTML report writers. | Produce a chronological account for the whole review, including unsuccessful attempts and changes of direction. [JSON writer](../../../src/report/json.rs) · [HTML writer](../../../src/report/html.rs) |
| Local web UI | The optional Rustal console serves browser pages on loopback over the authenticated control API. The CLI’s `serve` command starts MCP. | Add a read-only investigation view and an on-demand local launch path. [Console](../../architecture/rustal-console.md) · [Serve command](../../../src/cli/serve.rs) |

## Run purpose and permissions

A run is one task with a stable ID and one primary objective. Before the first work
request, record the run kind, goal in plain language, target and revision where applicable,
engagement ID, permitted capabilities and effects, and the evidence that would satisfy the
goal. Questions and follow-ups in the exploration ledger belong to that objective. The
goal describes the desired outcome. Authority comes from the configured engagement and is
narrowed for this run. [Engagement policy](../../../crates/scorchkit-policy/src/policy.rs)
· [Existing run authority](../../../crates/scorchkit-core/src/run_pipeline.rs)
· [Ledger goals](../../../crates/scorchkit-core/src/exploration.rs)

| Example run purpose | What counts as completion | Permission boundary |
|---|---|---|
| SAST on a named source revision | The selected checks produced results for that revision, with failed or skipped checks identified. A finding count of zero is valid if the checks ran. | Limit analysis to the approved source and analyzers. A URL, command, or credential found in source is evidence. It grants no right to contact a deployment, execute repository code, or use the credential. |
| Review DAST results for a named application | Report the observed coverage, findings, and gaps for the authorized application and test window. | Distinguish importing existing results from an expressly authorized, non-destructive runtime check. A source-review run cannot switch into runtime testing. |
| Reconnaissance from existing inventory | Reconcile the agreed inventory inputs, cite their provenance, and flag unknowns. | Passive inventory review confers no permission to probe a discovered host. |
| Assess a pentest or exploitation claim | Record the requested objective, supporting evidence and limits of the conclusion. If the available evidence cannot establish it, record the goal as unmet. | An exploitation objective can be documented. This review workflow does not dispatch autonomous exploitation or attack reproduction. |

The run kind selects eligible transitions. At the point of action, check the current
state, the run's allowed target, capability and effect, and the engagement's current grants.
Effect classes are explicit grants. A numeric level or a tool name alone is insufficient.
A resumed or retried request must still satisfy current authorization. Revoking permission
takes effect even when an earlier revision listed the action as available.

A detour inside the objective stays in the run. A change of purpose or increase in
authority requires a separately authorized, linked run. For example, a source review
can record a question about runtime behavior and finish with that gap. Its findings and
original authority stay attached to the SAST run.

## Proposed review process

A review host drives the session. ScorchKit stores the current state and validates each
requested transition against the last committed revision. The first workflow covers defensive
source review and interpretation of recorded results. A human can watch or return later.
Human approval is only required where the engagement already requires it.

| State | Work the agent can request | Condition to advance |
|---|---|---|
| Define the question | Record the run purpose, scope, permission limits, and what would answer the question. | A supported run kind, explicit authority, and completion criteria exist before work starts. |
| Select work | Cite existing material or propose an in-scope review step with its purpose. | ScorchKit accepts a supported request for this state and scope. |
| Collect results | Attach an attributable result, or record that the requested work failed, was interrupted, or produced no usable evidence. | The record distinguishes observed results from unresolved attempts. |
| Evaluate | Cite results, document a conclusion or a gap, and propose follow-up work. | Return to selection with a reason, or complete the review with an explicit outcome and any unresolved gaps. |
| Closed | Read and export the record. Request reopening against the last accepted revision. | Reopening records the reason and cites new evidence under the existing ledger rules. |

A change of direction is an ordinary request. For example, while evaluating a claimed fix,
the agent discovers that the report covers the wrong revision. It records the mismatch,
requests a return to selection, and identifies the evidence it needs. The original result
and decision remain visible. If the request needs a capability outside the current
engagement, the run records it as pending. Entering a workflow state grants no new authority.

## Delivery sequence and acceptance

| Increment | Observable requirement | How to verify it |
|---|---|---|
| 0. Purpose and authority | Every work request must fit the run objective, current state, and authorized effects. | Give a test engagement both source and runtime permissions. Start a SAST-only run and submit a runtime request through each supported entry point, including after restart. Verify a recorded denial, zero external calls, and the same run state. Revoke the source grant and verify the previously eligible source request also fails. |
| 1. Durable run record | Each accepted action appends its sequence, actor, time, prior and new state, stated purpose, outcome, and applicable artifact references. Raw observations and agent interpretations retain separate provenance. | Close the process mid-review, reopen by run ID, and reconstruct the same history. Retry a committed request after losing its reply and submit two edits against the same revision. Verify one entry per accepted change. Coordinate with the [named-revision work](INTAKE-saved-review-revisions.md). |
| 2. Enforced transitions | A client can discover the allowed next requests. The service validates the request again on receipt. A skipped stage, stale revision, or unsupported request gets a reason and causes no work or state advance. | Exercise the transition table through the real agent interface, including direct requests that bypass discovery, a detour, and a rejected close with missing evidence. Verify zero side effects for denied requests. |
| 3. Agent session boundary | In a managed review session, actions affecting the investigation must pass through the same state check, including actions requested through another ScorchKit entry point. Output supplied from elsewhere retains its external origin. | Attempt an out-of-order action over MCP and the control API. Verify both are rejected. Demonstrate the managed bot cannot use a separate shell or writable record store to bypass the workflow. A host with independent access can claim enforcement only for requests ScorchKit mediates. |
| 4. Documentation and local viewer | The same committed revision produces a machine-readable record and a human-readable timeline. The timeline shows the original goal and permission limits, questions, accepted and denied work, results, decisions, gaps, and linked evidence. Its final outcome distinguishes goal achieved, goal unmet, and interrupted work. It escapes untrusted output and uses the existing redaction and retention rules. | Run a review against a local fixture and compare the revision, event order, outcome, and citations in JSON, the written report, and the browser. Stop the loopback viewer, confirm the listener closes, then reopen the saved record with a new viewer process. |

Keep report generation independent of the viewer’s lifetime. The initial delivery stores
records locally under the configured retention policy. Publishing copies to a persistent
static web host is a later delivery decision.
