---
title: TICKET-073-review-application
status: done
ticket_number: 073
type: feature
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/review-application.spec.md
---

# Open a saved ScorchKit review from a project in ordinary OMP

## Summary

Open an enrolled project in OMP and answer plain questions about the selected saved record using an independently executable ScorchKit reader.

## Why

The personal chat profile, separate text comparisons and simulated role demo could all pass without showing the user which review was active.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the user launches OMP at an enrolled location, the application shall identify its selected review and distinguish unrelated locations. | Exercise a real interactive OMP session at two locations and a missing location. |
| REQ-002 | When a user asks ordinary review questions, answers shall distinguish zero cases, two cases, new evidence and an unavailable record. | Compare output with the independent Rust command through PTY and CLI. |
| REQ-003 | When a user selects another record, the application shall keep a project-specific selection and preserve original bytes. | Reopen after a change and check the source and selected label. |
| REQ-004 | When a local input, tool, role or saved state is untrusted or invalid, the application shall withhold the affected result. | Reject invalid requests, bad paths, modified assets, wrong pins and unknown commands without revealing inputs. |

## Scope

- Include The first two delivery steps. Prove project recognition, local question answering, source display, external saved input and restart using the packaged reader and a trusted OMP UI on Apple silicon.
- Exclude Live panel qualification, provider keys, public distribution, network access, scanner execution, general tools, autonomous control of another host and product sign-off.

## Locked decisions

- Ship a separate review-only executable using the same Rust projection. Bind each project outside the checkout. Keep the offline rehearsal intact. Directory contents cannot choose a reader, private project or executable. The first milestone must work with no model or file pasted in chat.

## Recon

- Compare the original records to the observed output independently.
- Check the actual interactive client and source records after restart.
- Carry the exact private record identity separately from its display.
- Use a fresh isolated context and pinned installation instead of assuming a runnable installed panel.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/review-application.spec.md`

## Log

- 2026-12-19: opened.
