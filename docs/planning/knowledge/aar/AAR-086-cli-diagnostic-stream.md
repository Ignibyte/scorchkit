---
aar: AAR-086-cli-diagnostic-stream
ticket: TICKET-086
pipeline: cli-diagnostic-stream
status: submitted
opened: 2026-12-20
submitted: 2026-12-20
effectiveness: 5
---

# AAR-086 — Separate CLI tracing from command results

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-webhook-json-output-001 | Ticket 084 | Use a deterministic filter on the individual process to expose the stream used for occasional warnings. |
| PR-scorchkit-process-output-contract-001 | Ticket 001 | Preserve the exact result bytes. Exercise an additional CLI family through an independent public process. |
| PR-scorchkit-cli-profile-001 | Ticket 040 | Keep the child coverage environment intact and keep the test independent of the size of the shared fixture. |

## What happened

The [PostgreSQL job at cb8387c](https://github.com/Ignibyte/scorchkit/actions/runs/50643635058/job/156269197659) passed the webhook regression but failed another CLI JSON decoder. The coverage job passed on the same source. A private PostgreSQL test reproduced mixed output for an independent read-only result. The CLI now sets one diagnostic writer, preserving the filter and the requested output.

## Novel findings

A list of commands requiring clean stdout missed another result writer. Setting the tracing writer once gives future commands the same stream contract. The test exercises both command families with a known filter and with the normal logging environment. Credentials remain in the disposable database environment. The changed tests avoid printing captured diagnostics.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | A warning or debug message could precede an otherwise valid result on stdout. | Hosted PostgreSQL and isolated local CLI list checks |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-cli-diagnostic-stream-001 | Set the diagnostic writer once at the CLI entry point and test results with both default and explicit filters. Capture stdout and stderr independently without dumping private diagnostics. | The default tracing writer used standard output. Feature-specific exceptions did not cover every command. |

## Effectiveness

The second public list contract failed before the correction. Both tests passed after removing the exceptions. All 96 reads parsed exactly once. A forced warning stayed visible on stderr and the invalid ID left stdout empty.
