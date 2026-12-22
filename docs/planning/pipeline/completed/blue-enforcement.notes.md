---
title: Enforce review assignments for every agent and subagent across Codex, Claude Code and OMP — notes
pipeline_id: e6f1d504-ba08-4e47-a252-ffe53b826781
---

# Enforce review assignments for every agent and subagent across Codex, Claude Code and OMP — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read host readiness, the callback reader, panel contract, OMP extension, control review notes, and the B04 public rehearsal. Reuse the existing fixed worker and project transaction. Local client preflight found Codex 0.179.0, Claude Code 2.1.355 and OMP 19.8.4. Distinguish a real client connecting from observed trusted lifecycle hooks. Missing events retain mandatory service checks.
- Confirmed B04A under the operator’s explicit overnight decision delegation. Carry all 12 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Bind a new management root to an existing approved, current review. The project operator holds a private random local key, with only its digest in the original database. Issue separate assignment authorities through owner-selected, exclusive private files. Every protected request checks the project, approved plan, digest and ancestry in the Rust service. Local operator, verified kit and Docker administrator stay trusted. The boundary governs managed records and actions, with host-wide shell isolation outside scope. Retain unbound historical documents and unrelated project features.
- Use the same advisory transaction and B04 frontier for checks. Attach only assignment identity to a worker occurrence. Reserve and validate active role, question, scope, parent limits and deadline inside the service. Refuse late results and protect the managed review from unbound B04 routes. Record filtered participant status, replies, outstanding questions, observation deduplication, redacted audit and an explicit end with gaps. An independent closing reply and completed evidence are prerequisites for successful closure. No automatic retry or provider.
- Extend project runtime Rust management, ledger, worker and dispatch, project CLI and local credential storage, migration, verified package inputs, bound MCP service and project-local host adapters. Preserve earlier callback code. Document grants and effects in policy, guide, change log, roadmap and knowledge record. New effects are limited to private local authority files, registered lifecycle observations and the existing fixed local checks. No user profile configuration or public deployment. Roll back the disposable kit via the retained volume and earlier client, without using a legacy client to resume managed work.
- Exercise CLI, direct service and isolated stdio across a synthetic hierarchy. Check out-of-order requests, parent revocation, stale or wrong credentials, independent close, explicit gaps, duplicate notices, races, lost sessions and redaction. Test each installed host independently using isolated authorized local fixtures. Mark any unobserved hook and all live model cases held. Run existing regressions, independent inspections, development and both delivery gates.

## Phase 3 — Implement

- Added the private operator binding, per-assignment authority, managed transaction and decision history in the project migration, runtime dispatch, managed policy, release ledger and worker. The project launcher now handles `managed` commands, checks adapter pins, starts MCP for a single assignment and accepts bounded lifecycle observations. Updated package inputs, project locks, the shared capability session and standalone stdio dispatch.
- The first implementation put the measurement in public inventory history. Kept managed measurements inside checksummed worker outcomes instead, preserving legacy positions and hiding protected rows from unbound reports, exports and inventory history. A separate integration assertion now checks both history routes. Exact accepted retries can return the prior decision after submission or close, with live identity and revision checks.
- Exercised `tests/managed.py` through the hierarchy and a last-attempt race. Ran `tests/managed_hosts.py` in a disposable home. Claude Code connected, OMP rendered the active tool and Codex called status, check and submit. The service recorded each connection. No live agent turn or trusted stop event was inferred.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness and data integrity | A manager reply blocked the independent closer and overwrote earlier answers. | high | Persist manager replies by question and include the map in the closing digest. Two-question rehearsal covers a retained proof and a direct check followed by independent attestation. |
| 2 | Correctness | MCP attested to a fresh digest without first displaying the snapshot. | high | Require the last digest actually returned by explicit status. The service rejects missing and stale digests. |
| 3 | Correctness | A denied connection notice disabled calls even after resume. | high | Track observations separately. A paused session resumes and rediscovers the check. |
| 4 | Correctness | A repeated finish with altered evidence looked like a successful retry. | high | Persist the canonical decision digest per returned request. Reject changed results and preserve the original. |
| 5 | Data integrity and correctness | Revoking a source stranded its completed proof. | high | Keep admissible measurements for their original ancestors. Revoke permissions immediately, reject reassignment of measured work, and reconcile through an authorized ancestor. Reject late results. |
| 6 | Data integrity | Reads and rejected actions could exhaust all finalization capacity. | high | Reserve the final accepted change and space for worker reconciliation. After 3072 decisions route routine read, retry and denial records to the service log, preserving the bounded journal for new changes. |
| 7 | Policy | Invalid typed actions by known callers lost attribution. | medium | Bind the verified actor, parent, revision and plan before returning a parsing refusal. Keep unverifiable callers unidentified. Check stale scope for audit as for other reads. |
| 8 | Policy | A pinned launcher and directory alone did not establish the callback session. | high | Require a private registration bound to the nonzero native session UUID, launcher, project, host, review, assignment and plan. Check changed pin, foreign session, replay and conflicting terminal event under a nonblocking hook lock. |
| 9 | Policy | A failed grant created an unusable credential and the launcher opened input before checking the assignment. | medium | Preflight the authority before local selection. Remove a new reservation on definitive refusal. Preserve the private reservation across ambiguous transport errors for an exact retry. |
| 10 | Simplification | The scoped view inherited an unsupported link hint. | low | Project only supported question fields and permitted evidence. Test the sibling view. |

## Phase 4 — Validate

- Built private linux-arm64 kit 1.3.4 with `python3 -IB integrations/project/package.py "$WORK/kit98f" --arch arm64`. Runtime formatting, runtime and core clippy with warnings denied and installer checksums passed. Archive SHA-256 `a9696f3416d82c7f687052a9acafc74da3489c293b80db3ae3f203e84ef1ccb0`. Reused the pinned offline worker. No deployment or publication.
- Personally exercised an empty local project with `init Trial`, `up`, footprint preview/apply for fictional web r1, `review open` on the shipped inventory plus three missing controls, `managed start` and `managed act` to grant BUILD one attempt. Opened a no-hook `managed mcp` client. Expected an early refusal, one count, a cited reply, and the same unmet requirements after restart. Observed `proof_required`, then two packages and citation `e762b537b7eb48b28fda30b8982f9de09a75238580b16097714d18575de81230`. After down/up, zero calls remained. Closure required proof and replies for audit, session and tenant and an independent close. Explicit end retained all seven gaps. Audit showed one accepted worker start and finish, one denied and one accepted reply, a denied close and an allowed end. Public inventory count stayed zero.
- `python3 -Bu integrations/project/tests/managed.py "$kit"` passed the hierarchy, two-client race, independent close, conflicting completion, retained manager answers, late completion, deadline, callback replay, stale revision, assignment denial and redaction cases. Changed authentication, scope or input yielded no proof. CLI, direct service and stdio agreed. Callback tests used synthetic observations and a private registration. A separate `managed_hosts.py` used clean native client homes with no model turn. Codex 0.179.0 discovered and called status, check and submit. Claude Code 2.1.355 connected. OMP 19.8.4 discovered the active tool. Each produced a service-side connection event. OMP's original cold start sometimes showed no tool even though the connection was recorded. Rechecked with generated per-client settings and a bounded initial catalog wait.
- Ran the existing ledger, worker, capability, original 1.2 footprint upgrade/rollback, full distribution and standalone defense suites, including actual local Codex discovery and the existing synthetic loopback OMP rehearsal. `just check` passed all 14 fast gates. Seven checks reserved for the full gate. No claims of native child/stop hooks, host-wide isolation, provider responses, an AMD64 run or live assessment.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.24% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Verified the no-hook hierarchy and real Codex, Claude Code and OMP client connections with a fictional ARM64 project.
- Submitted AAR-098. Close with the repository pipeline and run the full gate again after archival. The local 1.3.4 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A private count became visible in legacy history. | The shared worker initially persisted all observations together. | Put managed observations in verified private receipts. | Check public history, worker history and sibling evidence for the same operation. |
| 2 | Manager work blocked the closer. | The first reply sealed the ancestor and replaced any earlier manager reply. | Use a per-question map. | Include a manager-run check in addition to a delegated one. |
| 3 | Revocation removed accepted proof from the manager view of coverage. | Live authority and historical admission shared one check. | Keep the proof from the accepted transaction. | Exercise both orderings of a revocation and a worker return. |
| 4 | A fresh connection did not advertise a check after resuming. | Observational failure disabled the independent capability session. | Report connection and authority separately. | Reconnect while paused and explicitly refresh. |
| 5 | OMP sometimes rendered an empty tool list on cold startup, also in isolation. | The connection and publication require separate observation. | Provide a dedicated nonshared OMP profile with a bounded initial catalog wait. The test consumes the generated profile. All operation and worker timeouts are unchanged. | Never infer publication from configuration or a handshake. |
