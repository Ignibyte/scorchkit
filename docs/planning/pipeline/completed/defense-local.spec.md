---
title: Run offline inventory checks and cited reviews independently of OMP
pipeline_id: 9e378602-ba25-4105-89fc-a20b1410b531
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-093
ticket_doc: docs/planning/tickets/closed/TICKET-093-defense-local.md
aar: docs/planning/knowledge/aar/AAR-093-defense-local.md
created: 2026-12-21
---

# Run offline inventory checks and cited reviews independently of OMP — spec

## Intent

Add a separate offline defense command for local inventory quality, cited summaries and report checks. A local MCP client can request the same results for one operator-selected input without OMP.

## Scope

- In scope are four local inventory formats, metadata checks, reproducible report verification, stdio MCP, local installation and fixture-based acceptance.
- Out of scope are target operations, vulnerability discovery, general command execution, provider calls, OMP changes, public distribution and any change to existing project services.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator selects a supported regular file, the checker shall return its project-compatible count, fingerprint and citation. | Public CLI trials in four formats and comparison with the lab record. |
| REQ-002 | When inventory metadata is incomplete, the review shall identify missing fields or unresolved coverage without claiming release approval. | Positive, empty and incomplete fixtures. |
| REQ-003 | When an operator verifies a saved report, the app shall reject a different input or modified report. | Replay and changed-report tests. |
| REQ-004 | When a host requests local MCP interaction, ScorchKit shall offer only bounded review operations on the input fixed at startup. | Stdio discovery, successful requests, unknown operations and disallowed arguments. |
| REQ-005 | When the checker runs, Docker shall isolate a single-purpose nonroot process with no network, host mounts or runtime downloads. | Inspect the running container and exercise the CLI with OMP absent. |
| REQ-006 | When an operator requests a local installation, setup shall preserve existing projects, commands and evidence. | Collision, fresh install and post-install history comparison. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | A separate, pinned Kali-based headless checker with no extra tool suites | Preserve existing images and keep the operation limited to local data. |
| 2 | Validate the input once per session and disclose only normalized output | The client cannot choose a new file or run a command. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-093-defense-local.md`
- AAR: `docs/planning/knowledge/aar/AAR-093-defense-local.md`
- Architecture is described in the design notes and integrations/defense/README.md.

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
