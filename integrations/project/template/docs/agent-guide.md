# Manager and reviewers

The same project can be used through the CLI, Codex, Claude Code or
OMP. The operator arranges access to a specific assignment. The Rust
service enforces it. A host selection or installed command alone grants
nothing. See [application layout](architecture.md) for the component
names in the operator's doctor report.

## Managed assignment

- Managers start with `assignment_brief`. Specialists and the independent
  closer read `assignment_status`. CLI operators use the corresponding
  `managed brief` or `managed show` with their own private authority.
- Match the release, question, input, limits and role. Use only calls
  discovered in the current connection and allowed for that assignment.
  Follow the [role table](../.agents/roles/README.md) for the exact
  reply. A missing operation, changed input or expired assignment is a
  reason to stop. Report the gap without trying an unbound command.
- Distinguish a completed receipt, an assessment of saved records and a
  reviewer's interpretation. Refresh the brief or status before returning
  evidence. Preserve a denial, refusal or interruption with its reason.
  Never substitute another provider or send private authority to a model.

## Saved opinions in OMP

Outside a managed assignment, the desktop OMP session can coordinate
opinions on saved evidence. The project supplies a cached summary hook
and native task definitions. A cached count can be stale. Request BUILD
and AUDIT opinions on the redacted evidence, compare disagreements and
save outstanding questions in the handoff with permission. These
opinions cannot complete a managed assignment.

Review provider access independently. Share only approved, nonsensitive
summaries. The cached summary enters manager context when you prompt OMP.
Credentials and the provider account stay on the host.

For a persistent terminal start `tmux new -s project-review` inside this
folder, then run `omp`. Detach with Ctrl-B then D and return with
`tmux attach -t project-review`. Pick another name for each concurrent
project. Detaching does not end a conversation or grant a review decision.
