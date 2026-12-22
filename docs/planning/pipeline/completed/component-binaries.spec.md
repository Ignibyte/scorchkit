---
title: Give the runtime and measurement worker distinct executable names
pipeline_id: 8f7a3211-43e8-49b9-b46a-07bdaf95d52c
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-116
ticket_doc: docs/planning/tickets/closed/TICKET-116-component-binaries.md
aar: docs/planning/knowledge/aar/AAR-116-component-binaries.md
created: 2026-12-22
---

# Give the runtime and measurement worker distinct executable names — spec

## Intent

The kit runtime shares the full CLI name. The standalone host command and its measurement binary also use the same name. Name the primary packaged binaries scorchkit-runtime and scorchkit-worker. Preserve the public scorchkit, scorchkit-project and scorchkit-defense host commands and compatibility with previous entry points.

## Scope

- Use fresh versioned artifacts and update packaging references. No new program execution capabilities, extra privilege, new storage service or provider use.
- Exclude changes to operation grants, project data formats, provider setup and published channels.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the kit is built, ScorchKit shall provide distinct runtime and worker binaries and use their canonical names in container commands, service readiness and launcher requests. | Inspect the built images and exercise the real entry points. Verify compatibility names resolve to identical code. |
| REQ-002 | When the launcher selects a worker, ScorchKit shall require its exact pinned image and preserve the existing limits and input contract. | Compare a known fixture, mismatched image rejection and no-network operation before and after the change. |
| REQ-003 | When an earlier project exists, ScorchKit shall preserve the version-specific launcher, integrity checks, storage identity and rollback path. | Install with a previous kit present, transition a disposable project and return to the previous release. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep the crate package names and host CLIs stable. | Rename only the packaged binaries and canonical health and request commands. |
| 2 | Use relative links and one binary per final image. | Keep prior entry points usable without adding an extra executable payload. |
| 3 | Rebuild the native worker, record its immutable identity and cut a new local candidate. | The service and launcher check the same image and platform. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-116-component-binaries.md`
- AAR: `docs/planning/knowledge/aar/AAR-116-component-binaries.md`
- See `docs/architecture/project-runtime.md` and the design section in the companion notes.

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
