# Application-security workflow profiles

TICKET-017 defined provider-neutral context, profiles and inert plans. The
sections below explain those data structures for readers of existing plans.

## Boundary

The [current MCP catalog](mcp.md#tools) has retired the planning and launch
operations named in older workflows. A plan can record intent, requirements
and gaps. Only the engine can authorize effects. Neither a profile nor a
recorded `ready` state guarantees that an operation is available today.

The [Codex host](../guide/codex-plugin.md) owns model selection and any
Daybreak Blue access. Host interpretation stays separate from scanner evidence.

## Application context

`ApplicationSecurityContext` is assembled only after the existing `CodeScan`/`Passive` check for
the canonical local root. Its identity binds:

- the canonical code root, bounded detected languages, and root-relative manifests;
- one optional immutable Git change set containing distinct hexadecimal base/head revisions and a
  bounded canonical set of root-relative changed paths;
- host-declared root-relative artifacts and normalized application routes, each explicitly labeled
  as declared context rather than detected scanner evidence;
- configured persona labels without environment-variable names or values;
- project-registered HTTP(S) targets normalized without URL userinfo, fragment, or query values;
- the configured engagement capability and exact effect labels, which are inventory only; and
- typed gaps for missing or engine-unverified inputs.

The code adapter discovers languages and manifests through the existing bounded, no-symlink walk.
Routes and built artifacts are not guessed from arbitrary source text in this ticket. A host may
declare them, but their provenance remains visible. Project target membership is durable inventory,
not permission to contact the target.

## Profiles and monotonic expansion

Workflow profiles are separate from the existing quick/standard/thorough/pentest scan depths.
Every plan is a closed ordered list with stable step identities and one stable plan identity.

| Profile | Ordered coverage | Broad steps |
|---|---|---|
| `commit` | one host semantic change review covering the declared changed source, secret, and dependency surfaces | none |
| `pull_request` | commit coverage, then a full-root fast ScorchKit application code/SCA scan when explicitly executed | full-root code/SCA |
| `staging` | pull-request coverage, then registered-target application DAST | inherited full-root code/SCA and runtime target effects |
| `release` | staging coverage, then standard host repository review, full-root deep code/SCA, declared local artifact analysis, and project correlation | full-root repository/source/SCA, artifacts, runtime |
| `deep` | release coverage, then repeated complete independent host repository review | every inherited broad step plus repeated repository semantic review |

Commit plans fail when no exact change set is declared. Pull-request plans use the same boundary for
host semantic review, but clearly mark the deterministic root scan as broad. A deep profile never
runs automatically after a mutation. It is an explicit operator-selected workflow and still cannot
add credential, exploit, external-tool, filesystem, or runtime permission.

The Codex coordinator maps commit and pull-request semantic steps to
`$codex-security:security-diff-scan`, release repository review to
`$codex-security:security-scan` when selected, and deep repository review to
`$codex-security:deep-security-scan`. Those outputs remain labeled host analysis. Other hosts can
substitute an equivalent semantic-review capability without changing the plan schema or ScorchKit.

## Step model

Each `ApplicationSecurityWorkflowStep` records:

- a closed kind and owner (`host_analysis` or `scorchkit_engine`);
- exact scope (`change_set`, `code_root`, `artifact`, `registered_target`, `project`, or
  `focused_selection`);
- a ScorchKit MCP tool name or provider-neutral host capability name;
- whether the work is broad;
- required project, registered target, artifacts, routes, or focused selection;
- required capability and exact effect labels where an engine effect is possible; and
- `ready`, `blocked`, or `unsupported` state plus typed gaps.

The planner never calls the named operation. A missing input or unavailable
operation leaves a gap in coverage.

## Focused remediation

An optional `FocusedVerificationSelection` from attack-path correlation is identity-validated and
preserved as the preferred verification scope. The workflow creates only exact selector steps that
the current public tool contract can enforce. Unsupported rule, template, request, persona, or test
selectors remain typed gaps. The Codex skill must report those gaps and stop; it must not replace
them with a module-wide, profile-wide, repository-wide, or mutation-wide scan.

A broader fallback is a new explicit profile selection. It cannot be inferred from the fact that a
repair was made, a focused selector is unsupported, or a previous broad scan exists.

## MCP and plugin contract

The [coordinator skill](../../plugins/scorchkit/skills/run-application-security-workflow/SKILL.md)
uses current project records, catalogs and saved evidence. The planning
operations `application_context` and `plan_appsec_workflow` are retired.
[Host preflight](host-readiness.md) checks the proposed operation and its
transport. Report an unavailable step and stop. Never substitute
a terminal command, a different scope or an uncited model conclusion.

Use [saved-run review](mcp.md#tools) to verify supplied records or a dedicated
[managed session](../guide/managed-review.md) for an inventory question. Neither
provides general workflow execution.

## Compatibility and security invariants

- No core type or MCP input names an agent vendor.
- Compatibility network, enterprise, and cloud-account scanners are absent from every profile.
- Context inputs are bounded, canonicalized, sorted, deduplicated, and control-character free.
- URL credentials and query values are never accepted into the workflow context.
- Host analysis never becomes scanner evidence or a finding lifecycle transition.
- Profile selection never authorizes a target or effect.
- Planning never refreshes providers, resolves persona credentials, launches a process, or sends
  network traffic.
- Missing and unsupported work remains visible in every projection.
