---
title: Deliver the managed local investigation review workflow — notes
pipeline_id: 63e303b1-9762-4f58-9373-35ac7ebe6268
---

# Deliver the managed local investigation review workflow — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge from AAR-036, team-suite and the catalog inspection requires
  authenticated ownership, independent authorization and replay of stored state.
  No active bulletins. The existing four module families keep their own contracts.
  The task binding already fixes the primary goal. Use it for this review.
- The owner agreed to the roadmap and authorized continuing through beta readiness
  with module-based guidance. Preserve the dependency order within one vertical
  delivery, using a single local scenario as its acceptance test.
- The archived 036 delivery gate runs independently on the matching frozen guest.
  The pre-037 Mac archive fingerprint is 1c033ba4485ce0032558d0cbcd03dcfd9947c69282366777aa605c356b5362a8.
- Operator confirmation: the December 15 continuation explicitly approves the roadmap and autonomous delivery up to local testing.

## Phase 2 — Design

- Architecture: use the authenticated team cell as the sole service boundary.
  Bind one named goal and its question to encrypted, digest-addressed local input.
  The first source check inventories a retained Cargo.lock in memory. A separate
  imported inventory can describe a supplied CycloneDX report. A tool name never
  becomes an argv. Reuse the trusted executable resolver for known installation
  hints, and the validated finding store for exact observation references.
- Persist bounded, redacted events under a per-name PostgreSQL transaction lock.
  Recompute ledger transitions and verify identity, ownership and the original
  retention deadline before returning any revision. Denial metadata can append
  without advancing the review. Identical retries have the same parent and actor.
- Reuse cell RBAC, request admission and audit. The managed stdio process exposes
  only review operations. The existing authenticated loopback team transport serves
  the same records and read-only report. User-supplied interpretation stays labeled.
  The managed client has no shell or direct storage tool. Host isolation beyond the
  protocol remains a deployment responsibility. No new remote network or process
  permission, tool execution, enrollment or scanner effects.
- File manifest: core exploration review types and transitions, migrations/015,
  src/team service, objects, transport and review modules, storage findings,
  CLI args/dispatch and stdio entry, report renderer, managed skill and operator
  docs. Update exact migration counts. Extend integration, MCP and browser fixtures
  and register viewer checks in existing lanes without changing thresholds.
- Regression plan: exercise two real cells, typed loopback and stdio requests,
  competition and retry, archive expiry, wrong credentials, revocation, skip,
  interrupted work, observed versus imported material, new proof, tamper and
  restart. Compare escaped HTML, plain text and JSON against the committed record.
- Confirmation follows the owner's instruction to deliver the agreed review loop
  through local readiness. No real product, target testing or publication.

## Phase 3 — Implement

### Implementation record

The post-archive 036 DIFF command exited 0 in the frozen guest, with all 20 checks
passed, zero skipped and 38,186/61,226 lines covered (62.37%). Verified the guest's
receipt with `bash bin/pipeline.sh receipt`. The SHA-256 matched the recorded
post-archive Mac fingerprint above. Only then did the 037 files enter the guest.
This receipt belongs exclusively to the archived 036 state.

Implemented the roadmap increments in order under one ticket. The shared
`exploration::review` contract binds one inventory criterion to an encrypted
cell-owned artifact. Store free-form requests as context and require an exact
host result for proof of the fixed criterion. The cell rechecks current grants,
ownership and the selected module. A fresh task requires its own authorization.
No independent tool launch or tool installation is available.

Migration 015 stores encrypted events with their parent, a hash chain and
a unique accepted revision index. A leased service serializes name edits.
The same actor's canonical retry returns the original revision without moving
the head. An event uses the existing cell key and a separate authenticated
identity prefix. The original object owns the expiry and purge. Reopening
checks the scan, finding, observation and evidence digest in this project.
The asset and installation reads are passive local operations. Writing
review state needs work authority and local-state/active-safe. No new
listener, trust enrollment, raw object write facility or subprocess is
exposed by the managed MCP session.

One narrow MCP router, the authenticated team route and the CLI readout all
use TeamSession. The existing application workflow skill teaches discovery,
imports, stage progression and retry. The timeline supports a script-free CLI
export and a read-only route on the existing team listener. This reuses the
authenticated team transport in place of creating a second viewer listener.
The cell's existing exclusive lease still applies. The guide explains that
a host with independent shell or store access is outside protocol isolation.

The initial build exposed a local error alias shadowing the MCP macro return
type and two eagerly called error constructors. Corrected these and addressed
ownership, naming, documentation and visibility diagnostics. Focused strict
Clippy then passed. Added a two-project managed lifecycle to the existing
disposable team fixture. The initial run passed before the visual pass and
fixed snapshot assertion. Chromium showed the timeline count breaking across
lines. Keep event numbers at intrinsic width and move results above long IDs.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | The operator may ask a broader question than the parser can answer. | High | Keep the objective as context. The only provable goal is the declared count. Empty imported lists can succeed, gaps cannot. Confirmed both paths. |
| 2 | Security | The engagement permits more work than the bound run. A tool present on PATH could be mistaken for a permitted action. | High | Limit selection by purpose and check fresh grants on edit. Verified denial of runtime selection and a linked run after revocation. The managed stream refused shell, object writes and control calls. The simulated installed tool left no invocation marker. |
| 3 | Data integrity | A lost reply or competing writer can present an old parent. An input digest can recur in another project or after a purge. | High | Verified retry identity, one winning edit, aborted insert, explicit project separation, tamper rejection, expiry and evidence ownership. Kept the leased service lock and atomic SQL insertion with unique indexes instead of adding a second transaction lock. |
| 4 | Simplification | A separate viewer daemon would duplicate authentication and lease management. | Medium | Reuse the team route and the same checked projection for plain text, JSON and HTML. Reopened a pinned revision in a second process. |
| 5 | Presentation | Identifiers obscured the result, narrow step numbers wrapped and missing evidence could look pending after closure. | Medium | Show the inventory count first, distinguish unavailable counts, protect step numbers, label recorded denials and collapse scope details. Verified Chromium desktop, mobile and forced colors, including expanded details. |

The targeted all-feature strict lint and seven integration checks for team service,
recovery and upgrade passed. The test freezes the escaped HTML after normalizing
only the disposable run identity, engagement and clock fields. The original
console checks and the new timeline checks both passed. The host must separately
isolate shell and database access. This protocol cannot constrain unrelated
tools that a host exposes to a model.

## Phase 4 — Validate

An independent stdio client in the isolated guest used a disposable team database
and an encrypted report created by PUT on the authenticated loopback listener.
The generated version 4 Cargo.lock contained orchard, lilac and ivy at 1.2.3.
The SHA-256 was 0a0fccaf2a6d757c417bd059298dbf8b1206469439ebd7668a956e74805e177e.
After stopping the listener, ran `scorchkit --config review.toml review orchard-bom
--managed "$INPUT_ID"`. Listed the two MCP tools, opened a review, attempted
collection before selection, selected cargo_lock, collected the exact input,
evaluated its citation and closed the run. Expected one denied request, three
entries and a supported inventory criterion at revision 5. Observed all three
and six ordered events. In new processes, `review orchard-bom --output json`
returned the same events, terminal output identified the proof and the HTML
export matched authenticated GET /v1/team/reviews/orchard-bom/5 byte for byte.
Dropped the temporary database. No product, remote service or external tool
was used for this investigation.

Repeat the two-project scenario with the command in docs/guide/managed-review.md.
All seven tests in `cargo test --locked --all-features --test team_service
--test team_recovery --test release_upgrade` passed. Ran the console harness
in browser, render and css modes. All passed.

Development `just check` exited 1. Twelve checks passed. Cargo Audit and Deny
could not fetch advisories under the build account's DNS isolation. Fast mode
omitted coverage, browser, render, CSS, PostgreSQL and CLI/MCP by design.
Use the documented guest launcher `limactl shell --workdir=/ scorchkit --
scorchkit-validate` for `just validate`, which verifies advisory and registry
snapshots and runs all checks. Require a matching receipt before completion.

## Phase 5 — Complete

The pre-archive DIFF validation exited 0 with 20 checks passed, none failed
or skipped. The workspace covered 39,077 of 62,430 lines (62.59%).
The guest and Mac verified the same receipt before advancing the ticket.
The managed investigation test passed in integration, coverage and PostgreSQL.
The audit reported seven allowed warnings for the main lockfile and five for
the console. Both audit and deny passed under the existing dependency policy.
Worktree SHA-256 `07014a5268d6da133b55c1238954186200e884bf5b60b0efbc44ab44f63a7e08`.

Updated the README, managed review guide, team and storage documentation,
workflow skill, roadmap, changelog and knowledge register. Submitted AAR-037
on 2026-12-15 with effectiveness 4. Archive this pair in pipeline/completed
and TICKET-037 in tickets/closed via the completion command. That transition
invalidates the fingerprint and requires a fresh delivery run.

Local readiness is limited to retained inventories. Never interpret tool
presence as execution. A product trial requires a separately chosen input
and authorization. No product was accessed or tested during this delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | MCP build failed | A local result alias shadowed the handler signature | Use the unambiguous error path | Compile each feature state |
| 2 | Narrow step numbers wrapped | Long citations squeezed the leading column | Keep the index at intrinsic width | Inspect exported records alongside automated browser checks |
| 3 | Fast advisory checks failed | Development worker cannot resolve upstream names | Use the documented verified snapshot launcher | Check the independent release receipt |
