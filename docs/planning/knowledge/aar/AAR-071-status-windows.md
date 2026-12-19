---
aar: AAR-071-status-windows
ticket: TICKET-071
pipeline: status-windows
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-071 — Display one approved status in two read-only tmux windows

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-status-001 | Ticket 070 | Approve the private version and both renderings. Demand a separately confirmed screen digest. |
| PR-scorchkit-host-release-001 | Ticket 057 | Measure the executable against a separate trusted pin. Keep it outside the agent extension. |
| PR-scorchkit-callback-trial-001 | Ticket 067 | Observe the actual client and the independent state, including detach and missing windows. |

## What happened

Added the local display and an observed terminal rehearsal to the macOS offline check. Both windows receive the same approved redacted screen. Reattachment requires another operator decision. No program runs inside either pane.

## Novel findings

A read-only tmux client can detach on the tested host but cannot perform a regular window switch. A new client attachment to the selected role preserves the two windows without changing the record.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | The macOS client rejected the generic tty alias. An interrupted client could leave an alternate screen visible and a generic negative test could pass solely because its terminal was absent. | Initial manual attachment and independent inspection |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-status-windows-001 | Use the actual foreground terminal, compare both live captures and cleared histories, and require each rejection to match the intended reason. | A successful process exit or a blank stdout cannot establish which screen appeared or why it was withheld. |

## Effectiveness

Repeated the public viewer through an actual terminal. Verified a private empty server, matching captures, explicit reapproval, the policy denial and cleanup after terminal interruption. Confirmed that offline replay preserved the original record.
