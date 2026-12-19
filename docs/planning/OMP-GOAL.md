# ScorchKit OMP migration record

The account handoff has been resumed and [Ticket 062](tickets/closed/TICKET-062-omp-review.md)
is archived. Use the [operator instructions](../guide/omp.md) and
[observed results](../guide/omp-rehearsal.md). The following records the
original scope and starting conditions for historical reference.

## Original resume prompt (completed)

```text
/goal Resume approved TICKET-062 in /Volumes/Ext/Projects/scorchkit. Read docs/planning/OMP-GOAL.md and the active pipeline spec and notes. Finish all eight milestones, drive real OMP in tmux through the synthetic proof of concept, and continue through inspection, both delivery gates and final receipt verification. Preserve the uncommitted Ticket 061 work and the partial Ticket 062 files. Use simulated inference and synthetic saved evidence only. Do not read credentials, call live providers, scan targets, commit or publish. Report actual results and any remaining limitations.
```

## Outcome and authority

The operator approved the plan and design and requested completion. The account switch pauses implementation. Resume the one active pipeline. Do not create sixteen separate tickets or reset the checkout. This document records the goal for another session. It does not start a background job.

OMP is the primary operator interface. A TypeScript extension coordinates one manager, four specialist reviewers and an independent closer. The Rust reader determines formal outcomes and preserves evidence. The operator owns any later live work. The builder develops and tests the harness using synthetic data and an isolated loopback provider. Blackfrost protocol compatibility is a simulation here. DeepSeek is an unevaluated candidate for a future manager. RunPod and live provider qualification are deferred. No account or API key is needed.

## Starting point on 2026-12-19

- Run `bash bin/pipeline.sh doctor` and `bash bin/pipeline.sh status`. Use the repository pipeline skill. Read AGENTS.md, CONSTITUTION.md, SECURITY.md and the roadmap. Inspect the current diff and untracked files. Phase 3 was started through the pipeline script. Plan and design are already approved.
- The same **local checkout** is essential. Ticket 061 was validated and archived but remains uncommitted. Its receipt predates these edits. Several required files are untracked, including this handoff. A fresh clone will lack them.
- Read [the archived spec](pipeline/completed/omp-review.spec.md), [running notes](pipeline/completed/omp-review.notes.md), [ticket](tickets/closed/TICKET-062-omp-review.md), [AAR](knowledge/aar/AAR-062-omp-review.md), [specialist contract](../guide/specialist-review.md) and [host guide](../guide/review-host.md). The pipeline moves ticket and phase files on completion.
- In `integrations/omp/`, package.json, install.ts, release.ts, protocol.ts and provider.ts are untested drafts. No complete package exists. The installer references missing files. No new quality gate or full panel demo has passed. Start with a single child round trip and independent Rust fixture replay. Then implement review.ts, launch.ts, extension.ts, test.ts and the integration gate. Review all drafts before relying on them.
- Temporary Mac resources, if still present, include `/private/tmp/skomp.GRAGu8C7/omp`, `/tmp/scorchkit-target-501/debug/scorchkit` and `tmux -L sk062 attach -t scorchkit`. Check ownership, versions and hashes again. The tmux pane was a shell after the probes. Use a fresh private home for the actual demonstration. Rebuild the current Rust binary and verify its inventory. Temporary files can disappear and are not shipped dependencies.
- Use Node 24 or later. Node 24 was available at `/Applications/ChatGPT.app/Contents/Resources/node` on this Mac. Keep local tool paths out of the release. Use executable Cargo scratch space, canonical TMPDIR on macOS, migrated disposable PostgreSQL with real client tools, a matching browser driver and the pinned Rustal sibling. Run Cargo commands sequentially.

## Eight milestones and exit evidence

| # | Deliverable | Evidence needed |
|---|---|---|
| 1 | Qualify OMP v19.8.4 and document native capabilities, permissions, routing, schema and lifecycle limits. | Official release hash, actual CLI probes, compatibility matrix, and an explicit architecture decision. |
| 2 | Package the native extension, commands and versioned manager, specialist, closer, handoff, event and usage contracts. | Fresh extension load and negative schema, field, identity, length and authorization tests. |
| 3 | Connect the offline Rust reader and persist private project, plan, revision, roster, evidence, reply and checkpoint state. | Replaying the same request independently returns the same formal report. Crash recovery preserves accepted replies and rejects stale state. |
| 4 | Coordinate manager, TENANT, SESSION, AUDIT, BUILD and separate CLOSE sessions. | Actual OMP child runs with distinct host-bound authors, role-specific inputs and no general tools. Validate every response before advancing. Demonstrate partial progress and bounded concurrency. |
| 5 | Qualify provider behavior through a deterministic loopback chat-completions simulator. | Exercise streaming, yield, model selection, refusals, errors, malformed responses, timeout and limits. Distinguish simulated outcomes from tested transport behavior and live results. |
| 6 | Implement the operator commands, dashboard, diagnostics, budget and reporting. | Show status, project, review, agents, evidence, gaps, decisions, resume, report, usage, models and doctor via /scorch. Distinguish returned opinions from formal verification and estimated usage from charges. |
| 7 | Build a repeatable evaluation and rehearse the lifecycle in tmux. | Record actual inputs, outcomes, timing and failures. Exercise contradictory evidence, partial reviews, restart, independent close, remediation, retest and reopening through public interfaces. |
| 8 | Ship repeatable installation, release verification, migration, upgrade and rollback guidance. | Clean install, tamper rejection, CI integration, updated guides, changelog, knowledge register, AAR and green post-archive receipt. Keep historical readers and prior evidence intact. |

## Critical implementation details

1. The OMP CLI probe accepted a strict boolean through `yield.data` and rejected a string with exit 4. A native child failure still gave parent exit 0. One native task labeled plain text complete despite a requested schema. Use isolated strict OMP child sessions under extension control and validate output independently. Verify actual tool exposure, model, role, session, assignment, evidence digest and skill bytes. Keep auth, evidence authority and authorship outside the model.
2. Keep live accounts and private evidence outside the test harness. Prevent cross-role leakage, implicit retries on unchanged gaps, unsupported tools, hidden provider fallback and automatic closure. Use bounded audited operations, private atomic persistence, cancellation cleanup and safe diagnostic categories. An explicit refusal without an explanation differs from a missing reply.
3. Use the Rust reader's issued IDs and existing six repository skills. Keep the original input separate from the generated report. Attach the closer only after all applicable specialists have replied. Validate against the existing 512-byte, single-line opinion limit. Keep gap labels in the existing closed set. Invented model statements cannot become formal proof.
4. Test through public integration and end-to-end interfaces. No unit or mutation tests. Do not lower gates, suppress diagnostics, skip missing tools or rely on staging to hide changes. The old release's validation is not proof for this migration.

## Required demonstration and delivery

Drive tmux personally. Show the real OMP version, extension discovery and doctor. Start a fresh synthetic project. Leave three accepted replies and one explicit unresolved specialist. Capture status and usage. Restart the host, resume the outstanding role without duplicating prior work, obtain a fresh independent close and display the report. Compare it with an independent Rust replay. Exercise the negative paths and record the result, including whether sign-off is still missing. Save sanitized proof in the repository, not solely in a temporary pane. A standalone provider probe is insufficient.

Run `just check` during development. Use the repository transitions for implementation, independent inspection, validation and completion. Run `just validate` before passing validation and again after archival. Verify `bash bin/pipeline.sh receipt`, confirm no active pipeline and report the exact results. Leave changes uncommitted unless separately authorized.
