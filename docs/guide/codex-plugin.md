# Codex plugin

ScorchKit ships a Codex-first plugin at `plugins/scorchkit`. The package contains six focused skills
and a local stdio MCP descriptor. It does not change the engine's authorization model. The new
application-security workflow consumes provider-neutral MCP contracts that remain usable by another
host; Codex Security is a preferred semantic-analysis capability at the plugin layer.

## Model selection and Daybreak Blue

The plugin does not choose or provision a model. Codex uses the model selected by the operator or
approved workspace. For authorized defensive work, separately approved users can select
[Daybreak Blue](https://developers.openai.com/api/docs/models/daybreak-blue-latest), which OpenAI
documents as a frontier-model alias with safeguards calibrated for defensive cybersecurity.
[Trusted Access](https://learn.chatgpt.com/docs/cyber-safety) is specific to the approved identity or
service, workspace or API organization and project, offering, model, and product surface.

Daybreak Blue can perform the host-analysis steps in the same Codex-first workflow. It does not
grant an engagement, widen a target, bypass an effect check, execute a scanner outside ScorchKit,
or turn a model conclusion into scanner evidence. If the selected model or Codex Security
capability is unavailable, the affected host-analysis step remains unavailable. The plugin does not
silently switch models or broaden ScorchKit execution to compensate.

## Package boundary

The plugin starts an installed `scorchkit` binary with the `serve` argument. It does not embed a
binary, target, engagement, database URL, token, or credential. ScorchKit loads `scorchkit.toml` or
`config.toml` from the host workspace through its normal discovery order. Missing engagement policy
causes every effectful operation to fail closed.

`DATABASE_URL` is the only variable named for inheritance by the package. Catalog lookups and supplied saved-run reviews work without it. Access to project and finding records requires PostgreSQL.

The repository provides plugin source, not a marketplace installation. A marketplace owner can
reference `plugins/scorchkit` as a trusted local source. The repository does not modify personal
Codex configuration or store a marketplace entry.

## Current workflows

The plugin reads the tools published by the connected server. The current stdio and authenticated HTTP servers share the same contract.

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
behavior, phase ownership, safety language, and absence of raw command workflows. The
canonical quality gate runs the same repository-owned check. Development also validates the package
and each skill with Codex's plugin and skill validators.

Automated execution evidence uses only authorized loopback targets. ScorchKit does not ship remote
MCP transport, and the plugin must not be wrapped in an unauthenticated remote bridge.
