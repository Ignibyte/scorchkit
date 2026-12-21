---
title: TICKET-092-private-distribution
status: done
ticket_number: 092
type: feature
created: 2026-12-21
closed: 2026-12-21
intake:
pipeline_spec: docs/planning/pipeline/completed/private-distribution.spec.md
---

# Bootstrap inventory projects through a separate signed distribution

## Summary

Bootstrap an independent inventory project and start native OMP from a single command. Deliver signed releases outside the core repository.

## Why

The offline 1.2 kit requires manual extraction and ships both architectures and the compiler to everyone. Users should be able to install independently of the public core checkout.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator distributes a release, the public project shall contain only the bootstrap, public instructions, release metadata and prebuilt inventory artifacts. | Check visibility, allowlisted public contents and anonymous access independent of core. |
| REQ-002 | When a user invokes the bootstrap once, the kit shall preflight the host, select the local Docker platform, verify the release, initialize, start, check and launch native OMP in the new project. | Exercise a fresh Linux host with no source checkout, credentials or host Rust. Test missing tools and existing paths. |
| REQ-003 | When a project starts or builds a report, Docker shall reuse verified images, select ARM64 or AMD64 and defer the compiler until needed. | Check actual image identity, cold and warm starts, both architectures, offline installation and compiled output. |
| REQ-004 | When a release is prepared, the publisher shall bind the version and source to bounded artifacts, platform identities, hashes, SBOMs and signed provenance and check uploaded bytes before promotion. | Verify legitimate artifacts and reject changed or mismatched releases through public commands. |
| REQ-005 | When the operator requests an update, the command shall verify and stage the new kit while each existing project retains its pin until explicit upgrade or rollback. | Exercise independent pins, upgrade and rollback with a handoff, module and saved records. |
| REQ-006 | When handing off the distribution, the operator shall have repeatable installation, release, recovery and upgrade instructions. | Run consumer and publisher instructions, just check and both delivery receipts. |

## Scope

- Include public kit files, Docker images, host setup, pinned upgrades, publication tools and independent trials.
- Exclude the general scanner, provider credentials, real customer inputs and any remote target operation.

## Locked decisions

- Keep the application prebuilt and the OMP model under user control.
- Keep core public. Use npx with the separate public GitHub distribution repository.

## Recon

- Core is public at intake. Local 1.2 is a separate offline project kit. Its three images, CLI and public template are independently testable.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/private-distribution.spec.md`

## Log

- 2026-12-21: opened.
