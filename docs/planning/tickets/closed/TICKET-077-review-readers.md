---
title: TICKET-077-review-readers
status: done
ticket_number: 077
type: feature
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/review-readers.spec.md
---

# Read approved fictional review summaries through six attributed voices in OMP

## Summary

Let an operator ask about a selected saved record in OMP, preview an optional bounded fictional summary and receive six separately attributed interpretations without changing the formal report.

## Why

The installed reader already switches records offline. A simulation or an enabled account cannot show that live readers interpreted the same material or that interrupted work stays unresolved.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader is requested, the host shall first show the data, role, provider, model, sharing scope and local budget. Only a matching, fresh confirmation for this version may start requests. | Exercise ordinary chat and the private preview, wrong and stale confirmations, project switches, missing data, changed content and withdrawal. Ensure no unapproved request is made. |
| REQ-002 | When a permitted fictional panel is read, the application shall collect at most one response per requested role and associate each with the selected source, model, skill identity, client time and usage if known. | Exercise one provider contract in a private operator rehearsal on fictional counts. Require the exact signed candidate to repeat all six observations on each installation before qualifying it. |
| REQ-003 | When the application loses a response, reaches a limit, or encounters a decline or an interruption, it shall preserve completed readings and the reason for each gap without resending on restart. | Exercise withheld roles, spending cap, missing access, stop, restart, changed selection and offline recovery. Verify that missing usage and actual costs remain unknown. |
| REQ-004 | When an opinion conflicts with formal claims or evidence is absent, the host shall show the difference without changing the original records or allowing an approval. | Compare source bytes, original reports and explicit disagreement against the public status interface. Check separate project and history displays. |

## Scope

- Include Apple silicon saved-review host, explicitly authorized synthetic summaries, role questions, online and offline progress, consent, account and per-project limits, opinion history, installation guidance and terminal acceptance.
- Exclude Private report transmission, arbitrary chat or commands, tool delegation, production model enrollment, target effects, identifying evidence, credential transfer, inference of consent, replacement of a refused request, optional third-party readers and product release.

## Locked decisions

- Keep the verified OMP terminal offline. A native adapter can ask one fixed question per approved role at one exact endpoint using the current build’s Keychain item. Only an explicitly confirmed synthetic aggregate is eligible. The operator can choose the audience from a displayed preview without granting authority to a model. Each request must be recoverable as a separate bounded observation.

## Recon

- Bind sharing to the private source and typed rendering.
- Compare each reading to the original formal source. Keep charges and estimates distinct.
- Test normal questions and source changes in a real installed terminal.
- Retain the original command and keep version-specific credentials out of projects.
- Record a bounded request before dispatch and preserve ambiguous completion after restart.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-readers.spec.md`

## Log

- 2026-12-19: opened.
