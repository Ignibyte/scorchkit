# Codex plugin

The [ScorchKit package](../../plugins/scorchkit) contains six Codex skills and a
local stdio MCP descriptor. Check [available operations](#current-workflows)
before following a skill. The engine owns authorization on every host.

## Choose the right workflow

For a saved control request use the repository's
[specialist manager](specialist-review.md). Its six repository skills are
separate from the six skills packaged with the plugin. The host supplies
the approved sessions. The reader validates role assignments on standard
input. Stop hooks checkpoint a pinned review and never dispatch another
session. The [read-only Daybreak handoff](control-reviews.md#reconcile-daybreak-history)
uses a connected account for existing records.

## Model selection and Daybreak Blue

Daybreak Defense Factory connectivity and Daybreak Blue approval are separate.
Check [Trusted Access](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access)
for the identity and workspace you are using. A connected GitHub account or a
working Daybreak plugin alone cannot confirm Blue access.

| Sign-in | What to verify |
|---|---|
| Individual ChatGPT | Use the approved ChatGPT account in Codex. Individual approval does not carry over to an API key. |
| Managed workspace | Select the approved workspace. Check **Settings → General → Daybreak Access** and ask the owner to confirm your role and model permissions if it is missing. |
| API project | Ask the organization owner to confirm the project has Blue enabled. A default project is ineligible. Keep keys outside the repository. |

In the [Codex CLI](https://help.openai.com/en/articles/20001607-using-daybreak-in-codex-cli),
`codex login status` identifies the sign-in method. Check the Daybreak
control in the current session. Availability can differ by model within
the same account. If a general access check disagrees with an approval,
confirm the active workspace and check a supported model in the picker.

For a connection check in an empty directory, a supported CLI can request
Blue for one short reply. Check `codex exec --help` for the access option and
use a model your account lists as eligible. This example leaves the default
model unchanged.

```sh
codex exec --skip-git-repo-check --ephemeral --sandbox read-only \
  --model gpt-6-sol --cyber-access-program daybreak_blue \
  'Reply only PONG. Do not use tools or read files.'
```

A reply confirms that request succeeded. It says nothing about access on
another model, another workspace or a hosted workflow.

ScorchKit cannot grant Blue, silently switch models or extend an engagement.
Keep host analysis separate from scanner evidence.

## Package boundary

The plugin starts an installed `scorchkit` binary with the `serve` argument. It does not embed a
binary, target, engagement, database URL, token, or credential. ScorchKit loads `scorchkit.toml` or
`config.toml` from the host workspace through its normal discovery order. Operations protected by engagement policy
stop without the required grant. Verify storage access and caller authority
independently. Database migrations require explicit separate operator approval.
A job identifier cannot establish permission to read or cancel a job.

`DATABASE_URL` is the only variable named for inheritance by the package. Catalog lookups and supplied saved-run reviews work without it. Access to project and finding records requires PostgreSQL.

The repository provides plugin source, not a marketplace installation. A marketplace owner can
reference `plugins/scorchkit` as a trusted local source. The repository does not modify personal
Codex configuration or store a marketplace entry.

## Current workflows

The plugin connects to general MCP. Stdio and authenticated HTTP share
the [same catalog](../architecture/mcp.md#tools). The packaged workflows
use general stdio. Run the [host preflight](host-readiness.md) on a new
release or machine. Version 0.3.0 keeps retired names in boundary notes
and uses only published operations in its numbered steps. Stop at missing
steps and report the gap.

[Managed inventory](managed-review.md) uses a separate, dedicated stdio
session with `review_catalog` and `review_step`. It can count retained
records and cite them. It cannot start an installed scanner.

| Request | Available operations |
|---|---|
| Prepare or inspect a project | Read project and target inventory. Create project records or register a target when requested. |
| Review saved progress | Pass the original run, ledger and recorded digests to `review_saved_run`. Read the goal ID, run state, and outstanding coverage counts. |
| Explain a finding | Read its original evidence and project context. Keep host interpretation separate from observations. |
| Check existing work | Look up job status and scan progress. Cancel an existing job when requested. |
| Start or resume a scan | The direct-launch contract is retired. Report the unavailable operation to the user. |

Project registration and client attribution grant no execution authority. A supplied-record review checks internal consistency and grants no access to additional records. See the [published MCP operations](../architecture/mcp.md#tools).

## Validation

`bash bin/codex-plugin-contract.sh --selftest` verifies the package manifest, stdio descriptor,
six-skill inventory, structured-result guidance, Codex Security scan-class mapping, focused-stop
behavior, phase ownership, retired names in actionable steps, safety language
and absence of raw command workflows. The
canonical quality gate runs the same repository-owned check. Development also validates the package
and each skill with Codex's plugin and skill validators.

The packaged descriptor uses local stdio. ScorchKit also supports an optional
authenticated HTTP transport. Never expose the plugin through an unauthenticated bridge.
