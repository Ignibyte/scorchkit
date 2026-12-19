# OMP rehearsal on 19 December 2026

The [operator sequence](omp.md) ran on macOS arm64 with OMP 19.8.4,
Node 24.24.0, tmux 3.8 and a fresh all-features ScorchKit build. The
extension loaded from a private installation. Doctor matched six roles
and the Rust inventory
`c392da0ac254eb4fe915c59d8bf391555306ef7856d9cd3f54eb39f68728d7f6`.

The input combined the bundled panel, two synthetic saved cases and four
[observations](../../integrations/omp/protocol.ts). In particular, two
denied actions had only one recorded audit event. The audit reviewer
disputed that evidence. The session observation recorded only a sign-out
click. The build evidence lacked a digest. No control had independent proof.

| Interactive action | Observed effect | Attempts | Verified |
|---|---|---|---|
| `/scorch review rehearsal 8 refusal` | Three replies, SESSION refused without a reason, closer blocked | 5 | 0 |
| `/scorch usage rehearsal` | Estimated 7,665 input and 214 output tokens, 5,940 worker ms | 5 | 0 |
| Quit, restart, `/scorch status rehearsal` | Same replies and outstanding SESSION | 5 | 0 |
| `/scorch resume rehearsal` | SESSION alone returned, closer pending | 6 | 0 |
| `/scorch close rehearsal` | Separate closing commentary returned | 7 | 0 |
| `/scorch report rehearsal` | Four unexamined controls, two open cases, awaiting evidence | 7 | 0 |
| `/scorch usage rehearsal` | Estimated 11,052 input and 317 output tokens, 8,201 worker ms | 7 | 0 |

The agents view showed seven distinct sessions across six roles. Worker times
in launch order were 1,223, 1,206, 1,210, 1,147, 1,154, 1,110 and 1,151 ms.
Generation 15 had head
`a87800894247ca1040ca823bbb4c6f92ca762cc641fa08036bf41812dc03723d`.
Extracting its request and running a separate `scorchkit review-controls --fixture`
produced an empty sorted JSON diff against the saved report. The independent
stdout SHA-256 was
`9bd6fdeac35546eb2d2cd8f452a1648e872cc552b4a6b184c641bf04931bab28`.
New runs generate fresh session IDs and digests.

## Failure and recovery checks

The [public suite](../../integrations/omp/test.ts) exercised the installed
extension twice across a restart, compared every earlier attempt and the
full report, then terminated a separate interactive session during dispatch.
A new process recovered the interrupted round. A renamed directory, missing
tail, stale frame, duplicated session, wrong pin and edited skill all failed
closed. A one-attempt budget left the specialists unanswered. A manager
hold and duplicate roster prevented specialist dispatch.

A malformed opinion, wrong assignment, forged author and conflicting control
each triggered a rejected additional request. A 600-byte rationale failed
host validation. The simulator recorded model mismatch, policy denial, service
unavailability and rate limiting separately. Withholding the response hit
the real child deadline after 5,030 ms. None of these attempts counted as
a specialist reply. The Rust integration command
`cargo test --locked --all-features --test cli controls::repairs` passed
four cases, including signed repair, partial retest, rejection of changed
scope and reopening on later adverse evidence.

The OMP processes, streaming transport, restart and Rust replay were real.
All decisions came from deterministic loopback responses. This exercise
provides no live provider qualification, billing measurement, model quality
assessment, product verification or release sign-off.
