---
aar: AAR-116-component-binaries
ticket: TICKET-116
pipeline: component-binaries
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-116 — Give the runtime and measurement worker distinct executable names

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| AAR-115 and PR-scorchkit-kit-preflight-001 | Pipeline recall and source review | A host command can share an image executable name without running the same code. Qualify both canonical binaries and retain prior commands as image-local links. |

## What happened

Verified UID 65534 entry points, identical fictional results, unchanged isolation, previous-version rollback and historical evidence after restart.

## Novel findings

An upgrade changes the execution pin even when the package inventory and wire format are unchanged. Stored evidence still belongs to the original producer.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-component-binaries-001 | A new image pin blocked replay and risked attributing an earlier result to the current image. | A02 source and installation review |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-component-binaries-001 | Enforce the current image at begin and finish. Check previously qualified producers only while reading stored receipts, and use the recorded image in the brief. | The 1.2.0 path had no worker receipts. A second transition starting with 1.3.16 exposed a real compatibility failure before deployment. |

## Effectiveness

5 out of 5. The 1.2.0 path had no worker receipts. A second transition starting with 1.3.16 exposed a real compatibility failure before deployment.
