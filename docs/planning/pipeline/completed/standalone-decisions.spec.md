---
title: Decide whether Guardana and AgentShield improve the local review workflow
pipeline_id: c12b1465-5c16-4b5a-95fa-6bdf4734ae32
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-058
ticket_doc: docs/planning/tickets/closed/TICKET-058-standalone-decisions.md
aar: docs/planning/knowledge/aar/AAR-058-standalone-decisions.md
created: 2026-12-17
---

# Decide whether Guardana and AgentShield improve the local review workflow — spec

## Intent

Record a reproducible admission or exclusion for each separately distributed program against the released ScorchKit checks. An exit code or configuration grade cannot establish coverage, authorization or session completion. Admission needs an actionable difference on the intended workflow, bounded isolated execution and a verifiable supply chain.

## Scope

- Implement milestone 5A–5B comparisons in disposable local containers with invented actions and static fixture files. Keep measured summaries and source links in the repository.
- Exclude real host configuration, live tools or actions, customer or product records, external analysis services, third-party source or runtime dependencies inside ScorchKit, and any release or installation decision based on a score.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a tool is considered, the trial shall verify its distribution, dependency identities, license, execution limits and cleanup or identify an explicit blocker to admission. | Use pinned versions and compare exact packages with verified metadata. Distinguish publisher identity from a registry signature. Exercise missing binaries, malformed output, timeouts and output limits. |
| REQ-002 | When observing a synthetic document action, the review shall distinguish recorded violation, supported ordering and missing information. | Repeat the seven initial trace fixtures. Compare prior, denied, late, uncertain, missing instrumentation and truncated records with an unchanged native panel and Stop. Preserve counts and privacy. |
| REQ-003 | When reading a disposable host inventory, the review shall account for missing and unsupported formats against the release baseline. | Repeat the six static settings cases. Include a missing expected skill, unsupported formats and configuration drift. Retain coverage, discrepancies and unchanged native authority. |
| REQ-004 | When both results are reviewed, the release decision shall identify a distinct repeatable observation relevant to this workflow for any admission and a reason for each exclusion. | Obtain independent inspection. Keep both programs out of the required path. Schedule any admitted adapter for separate delivery before the rehearsal. Verify native behavior in their absence. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep actual traces, findings and credentials private. Use no host mounts or network in trial execution. Admit only if the reader is independently trustworthy, bounded and adds an actionable observation for the current role. | Treat tool output as a supplemental observation. Keep product verdicts, session completion and authorization under existing ScorchKit rules. Unverifiable or redundant readers require a recorded exclusion. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-058-standalone-decisions.md`
- AAR: `docs/planning/knowledge/aar/AAR-058-standalone-decisions.md`
- Run offline external programs only in isolated, ephemeral trials. Compare outcomes through public review-host and review-controls. Keep synthetic definitions, measured limits and conclusions separate from the engine, credentials and enforcement.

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
