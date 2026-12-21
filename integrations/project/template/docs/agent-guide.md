# Manager and reviewers

The desktop OMP process is the manager. The project supplies instructions,
the cached summary hook and native task definitions. Review and approve
provider access independently. Only share approved, nonsensitive summaries.
Credentials and the provider account stay on the host. The local summary
is included in the manager context when you prompt OMP.

Ask for BUILD and AUDIT opinions on a saved inventory, without sending source
files. Review the stated evidence and disagreements. A saved observation
survives a conversation. Save outstanding questions in the handoff before
changing sessions. The other role definitions are described in
[project roles](../.agents/roles/README.md).

For a persistent terminal start `tmux new -s project-review` inside this
folder, then run `omp`. Detach with Ctrl-B then D and return with
`tmux attach -t project-review`. Pick another name for each concurrent
project. Only grant access to the intended local operator. Detaching
does not end a conversation or grant a review decision.
