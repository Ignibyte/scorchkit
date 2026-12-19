# Agent integration

[OMP](../guide/omp.md) is the interactive host for the synthetic panel. The [host decision](host-readiness.md#omp-for-synthetic-rounds) describes how the controller isolates each session and replays the result.

ScorchKit treats an agent as a reasoning host around a deterministic security engine. The protocol, evidence and repository workflow are vendor-neutral.

## Boundary

An agent may propose targets, profiles, modules, priorities, explanations, and remediation. It cannot
grant itself scope or effects. Every effectful MCP, CLI, autonomous-runner, project, and schedule path
constructs the policy-gated `Engine` from the configured `Engagement`.

The `authorized_targets` field in `AgentConfig` is retained as a declared-target hint for host
compatibility. It is not authorization. Project target registration is also inventory, not
authorization. The engine checks the canonical target, capability, and effect class again.

## Specialist review host

The [manager](../../.agents/skills/scorchkit-manage-review/SKILL.md) selects
authorized sessions and retains the private roster. The offline
[panel coordinator](../../src/controls/panel.rs) binds each role to its
shipped skill digest, a round UUID, the normalized base snapshot and all
briefs. Sibling assignment IDs stay stable as replies arrive. The separate
closing ID binds the accepted note IDs. Superseded records cannot receive
new assignments. The existing stop mechanism seals the final snapshot.
No code in this path invokes a provider or acquires tool permissions.
See the [host workflow](../guide/specialist-review.md) for replay limits.

## Source layout

```text
crates/scorchkit-agent/src/
  config.rs   host-facing operational hints
  prompt.rs   host-neutral PTES workflow instructions
  lib.rs      manifest generation and typed reasoning payloads
src/agent/
  mod.rs      compatibility re-exports
  runner.rs   local recon → plan → scan → analyze → report adapter
```

## Manifest

`generate_manifest(&AgentConfig)` returns JSON for an MCP-capable host. It declares stdio MCP startup, embeds the host-neutral prompt, and states that
`engine_engagement_policy` is the authorization source.

```json
{
  "host": {
    "interface": "mcp",
    "vendor_lock_in": false
  },
  "mcp_server": {
    "command": "scorchkit",
    "args": ["serve"],
    "transport": "stdio"
  },
  "safety": {
    "authorization_source": "engine_engagement_policy",
    "scope_enforcement": "fail_closed",
    "exploitation": "requires_explicit_engagement_grant"
  }
}
```

The manifest does not contain the serialized engagement and does not create a grant. The server
loads that grant from `AppConfig` when it starts.

## `AgentConfig`

`AgentConfig` controls host behavior such as declared targets, maximum requested profile, project
preference, analysis preference, concurrency, delay, and database location. Its default depth is
`standard`, but a standard scan still fails unless the engine engagement grants the target,
`DastScan`, and `intrusive` effect.

```rust
use scorchkit::agent::config::AgentConfig;
use scorchkit::agent::generate_manifest;

let hints = AgentConfig::new(vec!["owned.example".to_string()])
    .with_depth("quick")
    .with_project("authorized-assessment");
let manifest = generate_manifest(&hints);
```

## Local autonomous adapter

`agent::runner::run_autonomous` is an in-process convenience path. It runs quick reconnaissance,
optional provider planning, the authorized profile, optional analysis, reporting, and optional
project persistence. It uses the same engine and provider configuration as the CLI. AI failure is
non-fatal and falls back to the selected deterministic profile. Provider planning and analysis use
the versioned `scorchkit.ai/v1` task contract. Agent prompts cannot bypass that typed boundary.

## MCP transport

Local stdio is the default. The optional authenticated Streamable HTTP
host binds principals to engagements. Both publish the [same catalog](mcp.md#tools).
The two-operation managed inventory session has its own stdio boundary.
Specialist rounds use the offline control reader and host-managed sessions.

## Host package

`plugins/scorchkit` is a host package. Its ScorchKit manifest points to the local
stdio MCP server and bundles a coordinator and five phase-specific skills for preparation, planning, execution,
reporting, and remediation verification. Check the published catalog before using the packaged workflows.
Some instructions still reference retired planning and launch operations.
Stop at a missing operation.

The package contains no engagement or credential values and does not create a marketplace entry.
Its `DATABASE_URL` declaration is a named environment pass-through, not a stored value. Runtime
configuration and authorization still come from `AppConfig`. The package is therefore an adapter
over the host-neutral MCP boundary, not a dependency of `engine`, `runner`, `storage`, or `ai`.

The plugin consumes generated MCP input schemas and prefers the versioned native structured result
envelope. The server retains the legacy text payload for older hosts. Every tool advertises a
read/local-state/external-effect class and complete conservative annotations. Local process
principal data and self-asserted client attribution are returned for traceability but never grant
authorization. The remote transport uses the authenticated principal binding.
See [the host package guide](../guide/review-host.md) for the operator-facing workflow.

## Development host

A host can load `.agents/skills/scorchkit-pipeline/SKILL.md` for repository changes. That skill is a
thin adapter to `bin/pipeline.sh`; it does not own phase state. Claude and other agents follow
`AGENTS.md`, `CONSTITUTION.md`, `SECURITY.md`, and the same scripts.
