---
aar: AAR-121-operator-autonomous-loop
ticket: TICKET-121
pipeline: operator-autonomous-loop
status: submitted
opened: 2026-12-23
submitted: 2026-12-23
effectiveness: 4
---

# AAR-121 — Generic autonomous operator loop discover not follow

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| AAR-120 + first live run | operator confinement + the "guided win" finding | Yes — the live JWT win used a persona that handed over the payload; this ticket exists to remove that crutch. Confirms OMP loops natively (18 runs) and `engage` already confines the surface. |
| `ROADMAP-engagement-operator.md` (E6) | roadmap loop-controller item | Yes — frames scope: a bounded loop + generic operator, not a bespoke engine; enables E10 acceptance. |
| TICKET-114 substrate | the two gated tools recon/web_request | Yes — the generic persona must describe capability generically, since only these tools exist until TICKET-124 grows the catalogue. |
| `PR-scorchkit-operator-tool-confinement-001` | 120 prevention rule | Yes — persona changes must not weaken the `--tools ''`/hook confinement; the budget flags are additive. |

## What happened

- Removed the Juice Shop crib from the operator persona, replacing it with a target-agnostic
  recon → hypothesize → test → confirm → stop method, and bounded the OMP loop with
  `--max-time`/`--max-cost`. The objective now lives in the run's GOAL, not the persona.
- The live baseline proved genuine autonomous discovery: with no payload in the persona, the operator
  reconnoitred, chose its own SQLi (`' OR 1=1--`, different from the retired crib's `' OR true--`),
  used the least-intrusive `validate` effect, and obtained the admin JWT — then stopped.
- Confinement from TICKET-120 held unchanged; an offline test now guards both the persona
  (no target-specifics, method present) and that the budgets and confinement controls are wired.

## Novel findings

- Discovery vs recall is observable: a different payload and a validate-first approach show the model
  reasoning the path rather than replaying a script. Keeping the objective in GOAL (not the persona)
  is what makes the persona reusable across targets.
- Two-layer enforcement is visible end to end: the deny hook gates the tool *surface* while the engine
  independently *rejected* an operation (a recon call), and the operator adapted without looping — the
  layers are complementary, not redundant.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

4 — the recalled knowledge drove the ticket. AAR-120's "guided win" finding is the entire reason this
work existed, and confirming OMP's native loop + budget flags set the scope (persona + budgets, not a
loop engine). New empirical confirmation (the operator discovering a different payload, the engine
rejecting a recon call) came from the live run, not a recalled note, so not a 5.
