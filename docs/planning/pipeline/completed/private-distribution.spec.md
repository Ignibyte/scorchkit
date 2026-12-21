---
title: Bootstrap inventory projects through a separate signed distribution
pipeline_id: 16d786ac-7aec-4a02-86b6-6f46acccd56e
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-092
ticket_doc: docs/planning/tickets/closed/TICKET-092-private-distribution.md
aar: docs/planning/knowledge/aar/AAR-092-private-distribution.md
created: 2026-12-21
---

# Bootstrap inventory projects through a separate signed distribution — spec

## Intent

Bootstrap an independent inventory project and start native OMP from a single command. Deliver signed releases outside the core repository.

## Scope

- Include public kit files, Docker images, host setup, pinned upgrades, publication tools and independent trials.
- Exclude the general scanner, provider credentials, real customer inputs and any remote target operation.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator distributes a release, the public project shall contain only the bootstrap, public instructions, release metadata and prebuilt inventory artifacts. | Check visibility, allowlisted public contents and anonymous access independent of core. |
| REQ-002 | When a user invokes the bootstrap once, the kit shall preflight the host, select the local Docker platform, verify the release, initialize, start, check and launch native OMP in the new project. | Exercise a fresh Linux host with no source checkout, credentials or host Rust. Test missing tools and existing paths. |
| REQ-003 | When a project starts or builds a report, Docker shall reuse verified images, select ARM64 or AMD64 and defer the compiler until needed. | Check actual image identity, cold and warm starts, both architectures, offline installation and compiled output. |
| REQ-004 | When a release is prepared, the publisher shall bind the version and source to bounded artifacts, platform identities, hashes, SBOMs and signed provenance and check uploaded bytes before promotion. | Verify legitimate artifacts and reject changed or mismatched releases through public commands. |
| REQ-005 | When the operator requests an update, the command shall verify and stage the new kit while each existing project retains its pin until explicit upgrade or rollback. | Exercise independent pins, upgrade and rollback with a handoff, module and saved records. |
| REQ-006 | When handing off the distribution, the operator shall have repeatable installation, release, recovery and upgrade instructions. | Run consumer and publisher instructions, just check and both delivery receipts. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Separate the distribution from the source. | User installations need no access to core. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-092-private-distribution.md`
- AAR: `docs/planning/knowledge/aar/AAR-092-private-distribution.md`
- Architecture in integrations/project/template/docs/architecture.md and the release operator guide.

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
