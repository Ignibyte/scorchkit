---
title: TICKET-104-blue-configuration
status: done
ticket_number: 104
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-configuration.md
pipeline_spec: docs/planning/pipeline/completed/blue-configuration.spec.md
---

# Compare saved deployment metadata with approved policy

## Summary

Add a CONFIG role and deterministic comparisons for owner-defined expectations. Use a strict projection of saved header metadata, declared settings, environment, deployment and capture time. Compare approved keys and normalized values with documented handling of case and repeats. Keep policy, declared intent and observed state separate. Start with typed rules and evaluate OPA only if existing rules are insufficient.

## Why

A declared setting and a saved observation may describe different environments. The team needs to know whether the supplied evidence matches its own policy.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a current record matches its baseline, ScorchKit shall record the exact deployment and policy question satisfied. | Compare a fixed expectation to two synthetic response classes. Close only the class with evidence. |
| REQ-002 | When a required field differs or is missing, ScorchKit shall identify the precise mismatch or unknown state. | Try case variations, ambiguous duplicates, explicit absence and incomplete capture. |
| REQ-003 | When a deployment or policy changes, ScorchKit shall mark dependent comparisons stale. | Replay an otherwise identical record from staging against production and repeat after a policy update. |
| REQ-004 | When intent and observation disagree, ScorchKit shall preserve both citations and the next owner. | Compare a declared setting to conflicting saved metadata without automatically changing the service. |

## Scope

Use saved, sanitized metadata only. No URL input, live HTTP, cookie or credential values, arbitrary policy programs or evaluation of unknown headers. Keep this supplementary to the four formal controls.

## Locked decisions

- One typed CONFIG question specifies one supported key, normalized expectation, explicit response class and maximum age.
- Require an exact, accepted project, release, policy, subject, build, deployment and environment. Use the service clock for current evidence and refuse expired capture reliance.
- Keep optional declared intent and the saved observation on separate pinned documents with independent digests and an explicit next owner.

## Recon

Read the input compatibility and replaced-evidence checks, control guide, B08 clock policy, B09 deployment binding and managed review stop rules. Existing formal controls distinguish a declared input from proof. Reuse the managed selection, guard and current footprint. No new source of authority or general policy interpreter.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-configuration.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Verified response classes, intent conflicts and rejection of superseded deployment and policy evidence using disposable projects. See [inspection and validation](../../pipeline/completed/blue-configuration.notes.md).
