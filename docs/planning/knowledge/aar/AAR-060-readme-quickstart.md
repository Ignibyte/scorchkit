---
aar: AAR-060-readme-quickstart
ticket: TICKET-060
pipeline: readme-quickstart
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-060 — Introduce ScorchKit with a runnable offline review

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| AAR-018 | README census contract | Keep both tested rows unchanged. |
| AAR-039 | Host guidance | Separate general MCP from managed inventory and panel review. |
| AAR-059 | Recorded rehearsal | Show how all replies can coexist with open cases. |

## What happened

The README now opens with a synthetic four-control review. Running the
documented commands produced four assignments, then one reply and three
outstanding roles. No control received a verified pass. Reusing the reply
in another round failed. The local preview rendered all ten messages in
the diagram and five tables at narrow and wide window sizes.

The pre-archive DIFF gate passed 20 checks with 63.89% line coverage.
The Mac and Linux worker verified the same worktree
`7253f7ffc887e8849bec1b2f653b871f4bc988f9007f6f75d50eef23f8b7ef75`.

## Novel findings

Showing the change from zero replies to one alongside unchanged coverage
makes the difference between an opinion and a formal check observable.
The example requires neither a configured provider nor a global installation.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-readme-path-001 | A source build leaves the executable outside a typical shell search path. | Original first-run instructions. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-readme-round-001 | Run the published example from a checkout and compare reply counts with verified controls. | A partial handoff should demonstrate progress without implying a pass. |

## Effectiveness

5 of 5. The earlier census test preserved the public counts. The host guide
and rehearsal kept all six panel roles distinct from the plugin workflows
and showed why a complete set of replies can leave a case open.
