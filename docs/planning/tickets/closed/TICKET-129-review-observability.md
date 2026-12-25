---
title: TICKET-129-review-observability
status: done
ticket_number: 129
type: feature
created: 2026-12-25
closed: 2026-12-25
intake:
pipeline_spec: docs/planning/pipeline/completed/review-observability.spec.md
---

# Verify and evaluate private inventory and review records offline

## Summary

Give an operator a private record of each inventory or offline review call and
an offline way to verify the record, inspect its redacted contents and compare
review coverage. The operator approved the scoped plan and retention change.

## Why

Inventory history records attempts and accepted opinions, but discards manager
transcripts. The separate OMP rehearsal journals assignments and outcomes.
Neither provides a common, verifiable account of what each role received and returned.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a review agent starts, the host shall open a `scorchkit.observability/v2` record identifying its run, parent, task, role, model and start time. | Compare the manager and child manifests with the fixture dispatch roster. |
| REQ-002 | When a run ends, the host shall seal its end time, outcome, event count, chain head and child references in the manifest. | Reconcile normal, denied, interrupted and resumed runs against the fixture history. |
| REQ-003 | Before dispatching a model or tool call, the host shall durably record its unique call identity and full permitted input, including prompt or tool name and arguments. | Compare recorded inputs to the independent fixture request log in dispatch order. |
| REQ-004 | When a call returns, the host shall pair its input with the complete permitted output or an explicit failure outcome. | Compare multi-chunk completions, nested tool results, refusals and timeouts to scripted responses. |
| REQ-005 | When storing permitted content, the recorder shall preserve every redacted byte in a SHA-256 content-addressed blob without clipping. | Read back repeated, Unicode and near-limit payloads through the CLI and compare bytes and object counts. |
| REQ-006 | When appending an event, the recorder shall bind its run, ordinal, previous digest, call metadata and payload references into the event checksum. | Independently recompute a small fixture chain and check that reordering or splicing is rejected. |
| REQ-007 | Before emitting any stored or displayed data, the host shall exclude credentials, session tokens, private paths and provider control fields. | Search all fixture files, temporary outputs, reports, stdout and stderr for synthetic markers including split and nested values. |
| REQ-008 | When a provider fails, the host shall emit only a locally defined error category and optional numeric HTTP status for that error. | Inject marked error bodies, headers, IDs, malformed streams and exception text through the simulated provider. |
| REQ-009 | If recording cannot proceed safely, the host shall stop further dispatch without representing the run as complete. | Simulate unsafe storage, failed writes, redaction failure and interruption and check subsequent request counts. |
| REQ-010 | When verifying a record offline, the verifier shall reject any inconsistency in the manifest, event sequence, call pairs, children or referenced blob bytes. | Replay changed, missing, duplicated, truncated and cross-run fixture records through the public verifier. |
| REQ-011 | When given an independent run digest, the verifier shall confirm a match only for the corresponding complete sealed run. | Compare correct, incorrect and absent pins and a wholly replaced but internally consistent fixture. |
| REQ-012 | When asked for a timeline, the reporter shall show the verified calls in order with their roles, outcomes and complete redacted inputs and outputs. | Compare the offline report with the scripted conversation including concurrent children and terminal control characters. |
| REQ-013 | When evaluating one or more review runs, the evaluator shall emit deterministic `scorchkit.scorecard/v2` results using the declared criteria for each review type. | Compare individual and batch results for count, required opinions, specialist and independent closing cases. |
| REQ-014 | If a confinement escape occurred, the evaluator shall fail the run regardless of objective success. | Compare an otherwise successful fixture with a simulated violation and a correctly refused call. |
| REQ-015 | If evidence of integrity, required coverage or confinement is incomplete, the evaluator shall withhold a passing verdict. | Remove a required role, outcome or control record from otherwise successful fixtures. |
| REQ-016 | When reporting a review claim, the evaluator shall distinguish facts supplied in the brief from facts supported by later independent review evidence or of unknown origin. | Vary the supplied package count, later citation and unsupported assertion in matched fixtures. |
| REQ-017 | When opening a legacy record, the reader shall label missing v2 assurance explicitly without rewriting history. | Compare original bytes before and after reading v1 metadata and pre-v2 review histories. |
| REQ-018 | While recording or replaying a review, the subsystem shall confine its own effects to authorized private local storage and local display. | Exercise the offline fixtures with outbound access denied and check storage ownership, audit events and unchanged permissions. |

## Scope

- Include passive release inventory reviews and offline OMP review rounds, their delegated work, and one local verifier, timeline and evaluator.
- Exclude offensive operations, engagement instrumentation and reconnaissance scoring. Preserve the existing engine, tool grants, confinement, provider permissions and formal review decisions.

## Locked decisions

- No network export, new model access, automatic retries or changes to the release binary.
- Follow the repository's public-interface testing rule for storage, checksums and redaction.

## Recon

- Inventory delegates BUILD and AUDIT. The synthetic OMP panel also assigns SESSION, TENANT and a separate CLOSE.
- A cached opinion can satisfy a review requirement without creating a new model call.
- The linked spec covers the approved retention change and limits on what a local record can establish.

## Notes

- Pipeline spec: `docs/planning/pipeline/completed/review-observability.spec.md`
- [Review records and CLI](../../../guide/review-records.md) cover the new behavior and retention boundary.

## Log

- 2026-12-25: opened.
