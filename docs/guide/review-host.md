# Review hosts and the OMP panel

Start with [OMP on Apple silicon](omp.md) for an interactive review of the
bundled fixture. Run `/scorch doctor` in the installed session, then
`/scorch review sample 8 refusal` to see one reviewer decline. The
[recorded result](omp-rehearsal.md) shows how all four reviewers can reply
while every control still lacks proof. For a standalone replay, use the
[CLI fixture](../../README.md#try-a-review).

The [maintainer’s account](../../README.md#why-we-use-omp) explains the
change of host. OMP coordinates synthetic sessions. Rust validates each
handoff and owns the formal result. Keep private records out of the simulator.

## Contract for other hosts

These steps describe the general [panel contract](specialist-review.md).
They require a host that can isolate reviewers and identify their sessions.

1. Give the host the [manager instructions](../../.agents/skills/scorchkit-manage-review/SKILL.md) and [panel contract](specialist-review.md). Confirm the project, revision, engagement, plan, model and permission for each redacted excerpt.
2. Ask the manager to open a round with the local control reader. Keep the roster and original records private. Verify skill and excerpt digests before sharing.
3. Start one isolated subagent per applicable assignment. Tenancy checks organization boundaries, session checks sign-out, audit checks event coverage and build checks release inventory. Each receives only its assigned question and approved excerpt.
4. Replay returned opinions. Keep unanswered rows open. Report the role, status and safe explanation for each gap. For an explicit refusal without an explanation, write “provider supplied no reason”. Silence alone cannot establish a refusal. Preserve other replies and never switch providers automatically.
5. When eligible, give a separate closing reviewer the issued closing assignment and sanitized summaries. Replay its answer. Preserve disputes and distinguish opinions from verified evidence. Use a terminal notice for interruptions and compare the saved decision on restart.

## Migrate an existing installation

Install the [OMP package](omp.md#install-in-a-private-directory) in a fresh directory.
Remove retired provider entries and binary overrides from `[ai]`. OMP uses
its own isolated session settings. Built-in inference defaults to disabled. The [optional Claude compatibility adapter](getting-started.md#optional-ai-analysis) requires explicit selection and enablement. No configuration is migrated automatically.

Use the [package manifest](../../plugins/scorchkit/manifest.json) and each workflow’s `agents/role.yaml` as data. Host support for these files varies. Load the linked instructions directly when needed. The six MCP workflows are separate from the specialist panel. Compare the [host inventory](host-readiness.md) with a freshly reviewed release pin before use. Retire old plugin registrations and callbacks in your own host settings.

For new imports follow the [saved records guide](saved-findings.md). Keep historical snapshots in their original format so their evidence pins remain valid.
