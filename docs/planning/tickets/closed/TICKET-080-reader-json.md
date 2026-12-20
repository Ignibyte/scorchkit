---
title: TICKET-080-reader-json
status: done
ticket_number: 080
type: bug
created: 2026-12-19
closed: 2026-12-19
intake:
pipeline_spec: docs/planning/pipeline/completed/reader-json.spec.md
---

# Reserve the fictional reader budget for compact JSON answers

## Summary

Make the six optional fictional readings more reliable within the existing token limit. Distinguish a provider-reported cutoff from other invalid replies without keeping rejected text.

## Why

A second operator observed an invalid answer with all 512 output tokens consumed. The journal preserved two answers and interrupted the remaining roles. No raw response was retained, so the precise reason is unknown.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator previews a fictional reading, the terminal shall identify the compact JSON request and the 512-token cap before confirmation. | Exercise the single-role and panel previews in real OMP and confirm stale permission, a zero allowance and no automated network access. |
| REQ-002 | When the confirmed reader requests a response, it shall request one short JSON object with the existing claim fields from the named model under the unchanged limits. | Check support on the selected service using a fictional format example. Verify each role on the new signed package on both private paths separately. |
| REQ-003 | When the provider reports a length cutoff, the reader shall retain validated usage, show the reason without retaining rejected text, and leave other roles unresolved without retry. | Review the result mapping, exercise the saved cutoff accounting and interruption in the public OMP terminal, then confirm the older reading and report remain separate after restart. |

## Scope

- Include Update the fixed text request, private offer, response classification, installed terminal integration and reading guides. Keep the same maximum budget, approved data, audience and order.
- Exclude Relaxing response checks, retries, charge increases, real evidence, arbitrary prompts, fallback models, target effects, public release or changed account permissions.

## Locked decisions

- Request JSON object mode and reasoning effort none on the already selected model. Ask for a short sentence. Require the same exact structured claims, credential boundary, output checks, source lock and daily allowance as before. A controlled format-only request returned the requested object and zero reported reasoning tokens. The hosted adapter must still reject invalid, incomplete or refused answers and keep each actual receipt.

## Recon

- Keep the journal, attempt reservation and withdrawal checks. Never resend interrupted work.
- Verify the installed terminal and rollback with the new complete signed package.
- Treat observed model outcomes as separate from formal claims. Include unsuccessful attempts with known usage in estimates.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/reader-json.spec.md`

## Log

- 2026-12-19: opened.
