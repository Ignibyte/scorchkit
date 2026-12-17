# Agent safety and host review

Reviewed 2026-12-17 for the [local review roadmap](../planning/ROADMAP.md).
The [host checks](../planning/FOUNDATION.md#4-host-and-skill-readiness) and
[tool comparisons](standalone-decisions.md) are complete. No separate reader was admitted.

**Start with the gap between what a host promises and what the saved record can prove.**
A [specialist assignment](../guide/specialist-review.md) binds the skill and the supplied
evidence. The host still verifies the bytes and the reviewer. Completing every assignment
cannot establish which actions occurred outside that record.

| When | Decision | Question worth answering |
| --- | --- | --- |
| When reconciling packaged skills with MCP | Use OWASP as a reference. Independently check host requirements suggested by ECC. | Does each step have an available operation and an identified authority? |
| After the [trace comparison](standalone-decisions.md#guardana-and-the-saved-panel) | Exclude Guardana ★ until the host supplies a verifiable action stream. | Can a reviewer distinguish a late decision from missing instrumentation? |
| When checking the release | Use native inventory and trust checks after the [AgentShield comparison](standalone-decisions.md#agentshield-and-the-review-host). | Is the host configured inconsistently before a review starts? |
| If a narrower need emerges | Defer Loophalt, OpenShell and Humanbound. | Is there a specific source coverage, runtime isolation or agent evaluation gap? |
| Current deployment | Decline Vetto. | Who maintains this enforcement boundary? |

★ marks the operator’s interest. The Guardana and AgentShield trials record local observations.
All other comparisons are proposals based on upstream files, published tests and
release metadata. The [distribution checks](standalone-decisions.md#reproduction-and-trust-limits)
apply only to the two completed trials. Other runtime claims and signing
arrangements remain unverified. Release links identify
published versions. Source links pin the inspected revisions, which can be newer. License
labels describe upstream repositories or packages, with dependency review still required.

For any later executable trial, record the artifact digest, platform, policy,
fixture digest, baseline, wall time, bytes, exit status, redacted result and cleanup.
Start in an isolated disposable directory with empty host configuration, no credentials
and denied egress. Stop on unexpected reads, writes, children or network attempts.
The [security policy](../../SECURITY.md) still governs every effect. Neither the
[general MCP router](../architecture/mcp.md#tools) nor the private managed stream
launches these programs. Keep external observations attributed and separate from signed
control decisions.

## guardana/guardana

**Excluded after the [follow-up trial](standalone-decisions.md#guardana-and-the-saved-panel).** Guardana distinguishes
[file checks, live model probes and recorded executions](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-analyze-trace.md#L8-L23).
Only the last directly addresses the host evidence gap. The
[Python CLI](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/packages/guardana-cli/pyproject.toml) at
[v1.7.2](https://github.com/guardana/guardana/releases/tag/v1.7.2) ([Apache-2.0](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/LICENSE)) can read a recording without a live target.
Keep live probes, server delivery, extra plugins and model evaluation out of scope.

**Measured result.** The [seven synthetic cases](guardana-trial.md#observed-results)
produced the same counts and exit statuses in two fresh containers. A file with no
promise to record an ending and a complete counted file both returned success.
Removing a promised ending gave an indeterminate result. Only the tool argument
check ran on the complete fixture. These observations support checking for lost
records. The follow-up measured ordering. Reviewer authority remains external.

1. Start with [trace inspection](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-trace-inspect.md#L37-L45). Compare what
   the producer claims to capture, how many records exist and what the review requires.
   A producer that never records approvals cannot answer an approval question.
   The [native v3 schema](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/schemas/trace-v3.schema.json#L452-L485) distinguishes this
   from an explicit record that nobody requested approval.
2. Compare the proposed authorization with the recorded effect. The
   [effect rule](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/packages/guardana-rules/src/guardana/rules/trace/unapproved_side_effect.py#L162-L231)
   matches on action and checks placement. A grant in the same or an earlier span can
   count unless its time contradicts that order. For a later span the
   [clock comparison](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/packages/guardana-rules/src/guardana/rules/trace/_order.py#L25-L40)
   can leave timing unknown. A shared action name cannot bind an approval to a unique
   ScorchKit principal, target and engagement. Use distinct synthetic action IDs. Keep
   ScorchKit's own authorization and audit records authoritative.
3. Require a counted end record. The [reader contract](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-analyze-trace.md#L168-L189)
   permits an older producer to omit the completeness promise entirely. A missing
   footer then gives no warning. Compare an independently retained full digest with
   [the bytes consumed](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-analyze-trace.md#L275-L289). Reject a prefix
   digest for whole-record review.
4. Preserve the [saved run v19](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/schemas/run-v19.schema.json#L5-L40) channels for
   findings, unverified checks, waivers, errors and observations. The
   [CLI](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/packages/guardana-cli/src/guardana/cli/analyze_trace.py#L187-L245)
   labels the trace as imported and redacts the analysis result. The optional
   [trace copy](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-analyze-trace.md#L82-L96) can still contain the original
   private material. Omit it and all reporters.

**Follow-up protocol.** Keep the same synthetic panel and terminal checkpoint.
Vary only a separate recording of an imaginary document update. Require approval and
effect coverage. Record a prior grant, an explicitly denied update shown as executed,
a grant after completion, an attempt with unknown outcome, missing instrumentation and
a lost final record. No update actually runs. Use the
[ordering cases](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/packages/guardana-cli/tests/test_trace_rules_never_pass_late_or_unrecorded_authority.py#L125-L179)
and [loss cases](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/packages/guardana-cli/tests/test_trace_reading_never_hides_a_lost_record.py#L128-L149)
as comparison points. Require the two adverse executions to surface, no such finding
on the prior grant, and visible uncertainty on all three incomplete cases. The guide predicts [exit 2](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-trace-inspect.md#L79-L103)
for missing required coverage. Inspection exited 0 in this version. Analysis exited 2.
The reader remains excluded. A future trial needs independently captured,
scope-bound per-action records. Reviewer prose cannot supply missing events.

## OWASP/MCP-Taxonomy

**Use separately as a vocabulary during contract review.** This is a reference document
with no executable or test verdict. The [combined reference](https://github.com/OWASP/MCP-Taxonomy/blob/b973c6db65fcb44964b7e8fe21de7853f8a26b9e/MCP-SECURITY-TAXONOMY-COMPLETE.md#L1-L16)
identifies a v0.1 taxonomy. The repository carries a [GPL-3.0 license](https://github.com/OWASP/MCP-Taxonomy/blob/b973c6db65fcb44964b7e8fe21de7853f8a26b9e/LICENSE).
Use links and original ScorchKit descriptions. Keep the
[eleven-domain design](https://github.com/OWASP/MCP-Taxonomy/blob/b973c6db65fcb44964b7e8fe21de7853f8a26b9e/MCP-SECURITY-TAXONOMY-COMPLETE.md#L242-L264),
[older seven groups and Top 10 mapping](https://github.com/OWASP/MCP-Taxonomy/blob/b973c6db65fcb44964b7e8fe21de7853f8a26b9e/MCP-SECURITY-TAXONOMY-COMPLETE.md#L2042-L2075)
distinct. A matching number across these lists carries no equivalence.

Use the host, client, transport, server and backend boundaries to locate the owner of a
test. For example, compare the packaged workflow's requested operation with the
[currently published inventory](../architecture/mcp.md#tools) and measure the actual
server catalog separately. Map
server authentication to the [remote transport checks](../architecture/mcp.md#remote-transport).
A label for authentication says nothing about the host's treatment of an unknown tool.

**Fixture and decision.** Use saved examples of an available read, a retired launch
request and a read carrying a fictitious client name. Require a transport, responsible
component, exact operation, applicable check and evidence link or open gap for each.
The unavailable request must stop and client attribution must remain untrusted.
Keep only mappings that clarify ownership or uncover an untested case. A count of
mapped categories cannot clear a control.

**Implementation.** [ScorchKit boundary checks](../architecture/host-readiness.md)
link the five responsibilities to the reader, router and integration evidence.

## affaan-m/ECC

**Rebuild the useful checks independently at packaging time.** [ECC](https://github.com/affaan-m/ECC/releases/tag/v2.2.3)
([MIT](https://github.com/affaan-m/ECC/blob/9e53ecea6400ec3ded1c1dfeaff1a88ed7b50b79/LICENSE), release v2.2.3) combines skills, scripts and host integration.
Its [skill validator](https://github.com/affaan-m/ECC/blob/9e53ecea6400ec3ded1c1dfeaff1a88ed7b50b79/scripts/ci/validate-skills.js#L1-L28) checks structure and
metadata. Its [Codex startup hook](https://github.com/affaan-m/ECC/blob/9e53ecea6400ec3ded1c1dfeaff1a88ed7b50b79/hooks/codex-hooks.json) runs a command.
[Tests](https://github.com/affaan-m/ECC/blob/9e53ecea6400ec3ded1c1dfeaff1a88ed7b50b79/tests/codex-native-hooks.test.js#L78-L90) expect context from the installed
plugin and failure when its root is missing. Loading the bundle would introduce an
execution path and host assumptions outside the [trusted Stop callback](../../SECURITY.md#local-review-callback-boundary).

Structural validation alone misses a well-formed skill naming a retired MCP operation.
A useful independent check would bind a packaged workflow revision to its required
host capabilities and compare each step with the current catalog. Include instructions
that belong to the host or CLI, such as opening a specialist session, in a separate
list. Never infer permission from a match or silently switch execution surfaces.

**Fixture and decision.** Give an offline checker a supported catalog read, a retired
step, a managed-only step on the general transport and a changed role file. Require
one supported read, two stops identifying the exact unavailable step, and rejection
of the old assignment digest. Accept only if the check identifies an incompatibility
before any hook or agent runs. Keep the six local skills and their existing identities. Combine this check with the
[OrbitCurve comparison](specialized-tools.md#orbitcurvefirmware-reverse-engineering)
so discovery and operation availability have one acceptance test.

### AgentShield

**Excluded after the [release comparison](standalone-decisions.md#agentshield-and-the-review-host).** ECC's
[security skill](https://github.com/affaan-m/ECC/blob/9e53ecea6400ec3ded1c1dfeaff1a88ed7b50b79/skills/security-scan/SKILL.md#L30-L99) points to a distinct npm
package, [ecc-agentshield](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/package.json#L1-L17), with an `agentshield` executable
([v1.6.0](https://github.com/affaan-m/agentshield/releases/tag/v1.6.0), [MIT](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/LICENSE)). The [discovery tests](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/tests/scanner/discovery.test.ts#L46-L123)
cover project MCP files and Codex artifacts. The [permission rule](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/src/rules/permissions.ts#L367-L425)
checks overlapping allow and deny entries only for a particular settings file type.
Discovery of a Codex file does not establish equivalent rule coverage.

This could flag inconsistent local settings before the reviewer connects.
ScorchKit's server tests cover the resulting principal and tool contract, leaving
host configuration to the operator. Require an explicit fixture root because
[path resolution](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/src/index.ts#L1418-L1440) can reach home configuration.
Exclude fixes, model use, online lookups, hook execution and external rules from
the [CLI options](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/src/index.ts#L286-L315). Treat [JSON output](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/src/reporter/json.ts#L32-L34)
as private. Findings can include local paths and literal settings.

**Measured result.** The [six-case trial](agentshield-trial.md) distinguished the
conflicting permission. An empty directory received the same grade as an empty
server map. Both exited successfully.
Require the [file count and findings](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/src/types.ts#L115-L182) to distinguish the
empty input, a contradiction only for the conflicting pair and no hook execution.
The release trial found no actionable difference for our host. AgentShield
remains excluded. A future trial needs a distinct policy issue on a supported
host with a known answer for each fixture.

## loophalt/loophalt

**Defer until a specific PHP coverage gap is documented.** This is a standalone
[Python source scanner](https://github.com/loophalt/loophalt/blob/5cf5bde26cda0fb3562dcb0b19fef631cff79b8d/pyproject.toml) with no declared runtime dependencies
([v1.4.0](https://github.com/loophalt/loophalt/releases/tag/v1.4.0), [MIT](https://github.com/loophalt/loophalt/blob/5cf5bde26cda0fb3562dcb0b19fef631cff79b8d/LICENSE)). It belongs before specialist review, alongside
the [existing code scanners](../planning/ROADMAP.md#current-source-census).
Its optional [MCP wrapper](https://github.com/loophalt/loophalt/blob/5cf5bde26cda0fb3562dcb0b19fef631cff79b8d/loophalt_mcp.py#L155-L183) checks a workspace root
when configured. That would introduce a different launch path with no demonstrated
benefit for saved evidence.

The [JSON writer](https://github.com/loophalt/loophalt/blob/5cf5bde26cda0fb3562dcb0b19fef631cff79b8d/loophalt.py#L22293-L22320) separates admitted files, skips,
rule errors and hidden baseline findings. These counters could help explain a
zero-result scan. The [empty directory test](https://github.com/loophalt/loophalt/blob/5cf5bde26cda0fb3562dcb0b19fef631cff79b8d/tests/selftest.py#L11757-L11794)
expects success with zero files. [Automatic configuration](https://github.com/loophalt/loophalt/blob/5cf5bde26cda0fb3562dcb0b19fef631cff79b8d/loophalt.py#L21130-L21148)
can change coverage, and [finding serialization](https://github.com/loophalt/loophalt/blob/5cf5bde26cda0fb3562dcb0b19fef631cff79b8d/loophalt.py#L206-L224)
includes source snippets. Pin settings and redact before retention.

**Fixture and decision.** Compare a harmless PHP template with a `.phtml` suffix,
[recognized by the scanner](https://github.com/loophalt/loophalt/blob/5cf5bde26cda0fb3562dcb0b19fef631cff79b8d/loophalt.py#L364-L370), unsupported text and
empty inputs with the existing code workflow. Require one admitted source file,
zero on both negative controls and no clean coverage claim for either zero.
Reconcile counters against the input manifest. Advance only for a repeatable,
independently verified difference that improves coverage reporting or addresses
a specific missed case. An additional format alone cannot justify another adapter.

## NVIDIA/OpenShell

**Defer deployment. Evaluate only if another host needs broader confinement.**
The [original project](https://github.com/NVIDIA/OpenShell) redirects to
[ai-openshell/openshell](https://github.com/ai-openshell/openshell)
([v0.1.13](https://github.com/ai-openshell/openshell/releases/tag/v0.1.13), [Apache-2.0](https://github.com/ai-openshell/openshell/blob/e3a752827b8b9e517cd4ea49fd702d6095249b59/LICENSE)). This is a sandbox runtime with
a gateway and [compute drivers](https://github.com/ai-openshell/openshell/blob/e3a752827b8b9e517cd4ea49fd702d6095249b59/docs/how-it-works/sandboxes/runtimes.mdx#L15-L29).
The separable [offline policy lint command](https://github.com/ai-openshell/openshell/blob/e3a752827b8b9e517cd4ea49fd702d6095249b59/crates/openshell-cli/tests/policy_lint_integration.rs)
has tests for malformed and oversized inputs. It checks policy files without
demonstrating what a running workload can do.

The [default policy](https://github.com/ai-openshell/openshell/blob/e3a752827b8b9e517cd4ea49fd702d6095249b59/docs/how-it-works/policies/default-policy.mdx#L62-L83)
denies outbound access in isolation, but providers can add rules. Even the
[effective policy display](https://github.com/ai-openshell/openshell/blob/e3a752827b8b9e517cd4ea49fd702d6095249b59/docs/how-it-works/policies/default-policy.mdx#L127-L148)
omits some runtime paths. The [Linux implementation](https://github.com/ai-openshell/openshell/blob/e3a752827b8b9e517cd4ea49fd702d6095249b59/crates/openshell-sandbox/src/sandbox/linux/landlock.rs#L416-L438)
allows a best-effort ruleset to degrade. The mandatory private-directory baseline
has separate requirements. Compare the actual restrictions of the chosen driver
with the [static Linux inventory client](../guide/isolated-review.md), whose
private stream requires no providers, new sockets, file opens or child processes.

**Fixture and decision.** In a future disposable environment use the same synthetic
one-package inventory and denial checks as the Linux profile. Require identical
count and citations, all expected denials, no credential visibility, teardown
on timeout and refusal before launch if required protections are unavailable.
Record effective policy revision and resource cost. Only pursue the larger
runtime if it supports an otherwise unavailable host with those guarantees.

## shleder/vetto

**Decline as an enforcement dependency.** The requested
[shleder/vetto repository](https://github.com/shleder/vetto) returned HTTP 404
during review. The [npm registry record](https://registry.npmjs.org/@shledery%2fvetto)
marks version 0.6.5 deprecated because the project is archived and unmaintained.
The [published Rust manifest](https://docs.rs/crate/vetto/0.6.5/source/Cargo.toml.orig) points to that repository and
declares Apache-2.0. The [crate metadata](https://docs.rs/crate/vetto/0.6.5/source/.cargo_vcs_info.json) identifies an
upstream revision that could not be reconciled against the original repository.
Do not substitute a similarly named repository.

The [packaged architecture](https://docs.rs/crate/vetto/0.6.5/source/ARCHITECTURE.md) describes a standalone command
wrapper with distinct isolation levels and post-session reports. Its reduced Linux
mode has fewer namespaces and a documented descendant-cleanup limitation.
Observation depends on platform capabilities and sanitization is best effort.
The [exit definitions](https://docs.rs/crate/vetto/0.6.5/source/src/exit_codes.rs) distinguish timeout, refusal to start and
policy denial. [Policy tests](https://docs.rs/crate/vetto/0.6.5/source/tests/policy_ir_phase2.rs) cover unknown fields.
Those distinctions are useful when reviewing ScorchKit's process audit trail.
They cannot establish containment or complete observation.

**Fixture and decision.** Reconsider only with verified maintenance and provenance.
Then use an inert local child and synthetic timeout, invalid policy and denied
operation cases. Require distinct recorded reasons, zero child starts for invalid
policy, no surviving descendants and no private markers in reports. Keep the existing
process owner and isolation checks until equivalence holds on each proposed platform.

## humanbound/humanbound

**Defer active agent evaluation. Rebuild only the distinction between failure
and incomplete evidence if a new reader needs it.** The [Python package](https://github.com/humanbound/humanbound/blob/a2113f8907c866ee9f45bec718a46b51396969fe/pyproject.toml)
includes the `hb` CLI ([v2.17.0](https://github.com/humanbound/humanbound/releases/tag/v2.17.0), [Apache-2.0](https://github.com/humanbound/humanbound/blob/a2113f8907c866ee9f45bec718a46b51396969fe/LICENSE)).
The [local engine](https://github.com/humanbound/humanbound/blob/a2113f8907c866ee9f45bec718a46b51396969fe/docs/docs/local-engine/index.md#L13-L43) orchestrates interactions
with a target and a model provider. This could evaluate an agent product in a separate
lab. The current panel examines supplied observations and needs no additional judge.

Local execution still needs an egress review. The [privacy notice](https://github.com/humanbound/humanbound/blob/a2113f8907c866ee9f45bec718a46b51396969fe/PRIVACY.md#L35-L52)
describes default telemetry and a final opt-out event. The
[client implementation](https://github.com/humanbound/humanbound/blob/a2113f8907c866ee9f45bec718a46b51396969fe/humanbound_cli/telemetry/client.py#L155-L178) includes
that event path. The [runner](https://github.com/humanbound/humanbound/blob/a2113f8907c866ee9f45bec718a46b51396969fe/humanbound_cli/engine/local_runner.py#L230-L279)
can save partial results after failure, which its [tests](https://github.com/humanbound/humanbound/blob/a2113f8907c866ee9f45bec718a46b51396969fe/tests/unit/test_local_runner_partial_results.py#L54-L84)
explicitly cover. A result directory alone cannot prove completion.
[JUnit export](https://github.com/humanbound/humanbound/blob/a2113f8907c866ee9f45bec718a46b51396969fe/docs/docs/local-engine/output-formats.md#L64-L70) can carry transcripts.

**Fixture and decision.** Compare three invented saved records offline, with a
completed observation, a failed runner retaining one observation, and an error
from the judge. Preserve the observation on the interrupted run, mark both
incomplete cases unresolved and expose no transcript in the report. If the current
reader can record those gaps, stop there. Revisit the executable only for a
separate authorized evaluation with demonstrably controlled egress, retention,
model selection and cost. A posture score cannot sign a control result.
