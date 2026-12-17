# Incident lessons, assessment frameworks and model claims

Reviewed 2026-12-17. These nine references inform product decisions. No external
assessment engine, model or service ran. Stars record the initial shortlist.
The [source register](source-register.md) distinguishes branch snapshots from
releases. The [agent review](agent-safety.md) covers host controls separately.

## Microsoft Threat Intelligence

**Use the incident to set an admission test for all executable dependencies.**
Microsoft reports that the DEUTZ diagnostic software update channel delivered malicious
updates affecting more than a thousand devices across hundreds of organizations.
It observed seven revisions and deliveries in less than two hours. It describes
a possible ARTEX derivative. Attribution remains uncertain, and the report marks
the final transfer in its diagram as unconfirmed.
[Microsoft incident report, December 14](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/)

For ScorchKit, recording a familiar binary name and version cannot establish
which bytes produced an observation. Consider a reviewed package whose update
location later serves different content. A future admission check should bind
the executable, rules, platform and dependency set to a reviewed digest and
publisher. Resolve updates outside a review session. Reject a changed file even
when its version text matches. Preserve the earlier evidence with its original
identity and identify reports affected by a later revocation. Test this with two
harmless fixture files carrying the same version banner.

## Cloud Security Alliance ARTEX research note

**Keep the local design independent.** The November 16 analysis distinguishes
raw fork counts, identifiable variants and visible deployments. Its discussion
of repeated hosting templates shows why an endpoint count is a poor estimate
of distinct operators. It also documents the original distribution's withdrawal
and reports of a compromised derivative image. The authors synthesize multiple
reports, some describing overlapping activity. Counting them as independent
confirmations would inflate confidence.
[CSA analysis and cited research](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-frameworks-in-the-wi/)

Apply that distinction to evidence. Two agents quoting the same tool result
supply one observation. Preserve the producer and original record identity
across handoffs. Check that replaying a second rendering of the same record
cannot satisfy the independent verifier requirement. Keep the
[earlier architectural comparison](../architecture/artex-clean-room-port.md)
as design history. No upstream distribution, fork, prompt or runtime is needed.

## usestrix/strix

**Rebuild the coverage distinction for manager closeout.** This is an agent
runtime with its own lifecycle and reporting. Its
[coverage tests](https://github.com/usestrix/strix/blob/9ae36aca3a71f78928dac840468d507785d843b3/tests/test_report_coverage.py) distinguish self-reported
work, missing assignments, follow-up, exhausted budget and unfinished workers.
The [finish tests](https://github.com/usestrix/strix/blob/9ae36aca3a71f78928dac840468d507785d843b3/tests/test_finish_coverage_gate.py) expect a warning
even for an empty ledger. Warning an agent to do more work is a weaker assurance
than a persisted, independently verified completion decision.

One test accepts synonymous labels. For ScorchKit use exact plan identifiers
and keep free text for human explanation. Compare expected assignments, actual
returns and accepted evidence side by side. A completed manager with one
missing return must still report a gap. A specialist's note alone cannot close
it. Exercise restart and an exhausted budget against the same saved fixture.
The [telemetry policy](https://github.com/usestrix/strix/blob/9ae36aca3a71f78928dac840468d507785d843b3/strix/telemetry/README.md) describes analytics
including model and environment metadata. Importing the runtime would add a
second authority and another data boundary for a reporting improvement.

## LumosLab-Innovation/OpenHunterAI

**Rebuild a report consistency check.** The
[scope record](https://github.com/LumosLab-Innovation/OpenHunterAI/blob/53dc2756d4ae3299730cab5c3b2edb965194d46d/contracts/schemas/scope-snapshot.schema.json)
separates permissions, exclusions and capture time. The
[report contract](https://github.com/LumosLab-Innovation/OpenHunterAI/blob/53dc2756d4ae3299730cab5c3b2edb965194d46d/contracts/schemas/report-content-v1.schema.json)
distinguishes coverage-only output from a findings report and requires a
developer handoff, coverage and retest material. It admits additional fields
at the top level. Merely validating that schema cannot establish that all
evidence matches the reviewed revision or that extra content is safe to export.

The [readiness checklist](https://github.com/LumosLab-Innovation/OpenHunterAI/blob/53dc2756d4ae3299730cab5c3b2edb965194d46d/docs/PRODUCTION_READINESS.md) separates
the original report from later status. The
[upstream review policy](https://github.com/LumosLab-Innovation/OpenHunterAI/blob/53dc2756d4ae3299730cab5c3b2edb965194d46d/docs/MANUAL_UPSTREAM_ENRICHMENT_POLICY.md)
requires manual review of selected references. Treat both as design statements.
The [license](https://github.com/LumosLab-Innovation/OpenHunterAI/blob/53dc2756d4ae3299730cab5c3b2edb965194d46d/LICENSE) identifies PolyForm Noncommercial 1.0.0.
Keep all schemas and implementation independent. Compare a frozen private
report with a later fix receipt. The original bytes should remain unchanged,
and each current status should identify its own evidence and date. A foreign
revision should leave that status unresolved.

## kabiri-labs/rcekit

**Decline.** This is a packaged executable, as the
[Python project metadata](https://github.com/kabiri-labs/rcekit/blob/4d874913003d68975c63b90d484a995bf0db0349/pyproject.toml) confirms. Its
[security policy](https://github.com/kabiri-labs/rcekit/blob/4d874913003d68975c63b90d484a995bf0db0349/SECURITY.md) places generation of offensive material
inside the product's intended scope and limits support to the latest release.
Neither the output nor the maintenance model fits a pinned offline comparison
of control evidence. There is no missing input here for the manager, product
owner or verifier. Retain the existing signed test-result path. No installation
or runtime evaluation is warranted.

## samugit83/redamon

**Rebuild two privacy regression checks.** The useful evidence is in the
[redaction tests](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/agentic/tests/test_redaction_vectors.py#L24-L46)
and [retention tests](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon_orchestrator/tests/test_log_retention.py#L193-L290).
They test repeated redaction, Unicode edge cases, records still in use and an
incomplete response from a source needed for cleanup. This addresses a different
question from whether a reviewer can open an artifact. It asks what survives
rendering and what a cleanup job may safely delete.

Create independent harmless markers in synthetic records. Compare saved,
rendered and exported views and run redaction twice. Verify a second pass
preserves the first safe result and an incomplete inventory cannot trigger
deletion. Make a paused cleanup visible to the operator. Avoid the wider
platform. Its [third-party inventory](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/THIRD-PARTY-LICENSES.md)
describes separately licensed components and runtime downloads. A top-level
license cannot describe the whole deployment.

## 1N3/Sn1per

**Decline the umbrella executable.** The [release history](https://github.com/1N3/Sn1per/blob/0e1cbf4155660901d69f0301161f2b92981e7246/CHANGELOG.md)
documents upstream installation fixes, changing dependencies, parser changes
and an external service integration. A version for the wrapper alone would
leave multiple data paths and child versions unspecified. Its
[community terms](https://github.com/1N3/Sn1per/blob/0e1cbf4155660901d69f0301161f2b92981e7246/LICENSE.md) include attribution, branding, product
reuse and redistribution conditions. Treat future use as a separate review.

The existing [adapter checklist](../tools-checklist.md) already distinguishes
individual tools and their prerequisites. A useful addition must be able to
identify its exact inputs, result, timeout and failure independently. A single
aggregate success code would obscure those distinctions.

## Cantina Apex Flash

**Defer any model change.** The [vendor page](https://www.cantina.security/apex-flash) and
[model card](https://huggingface.co/cantina-security/apex-flash-1)
describe a security-specialized model. The card reports 40 of 60 first draws
solved versus 36 for its base model. Its 60 tasks are three views of 20 held-out
cases. Outcomes from the same case may be correlated. Four more successes on
that set do not establish a general improvement in evidence review. The
listed 321 billion parameters also make hardware, latency and local operating
cost separate questions. The published price estimates are specific to the
vendor's evaluation setup.

Revisit only if the current host shows a measured deficit on defensive review.
Compare blinded, synthetic saved cases with missing, duplicated and contradictory
evidence. Split by case family, score unsupported closure first, then correct
abstention, evidence attribution, time and total cost. Hold the manager,
permissions and records constant. No model weights or private records moved.

## Confidential inference and ACK

**Defer the hosted service.** The product page at <https://adverserial.ai/>
distinguishes available confidential inference, an ACK demonstration and
enterprise connectors in development. The [documentation](https://adverserial.ai/documentation)
and [verification registry](https://verify.adverserial.ai/) describe a way to
inspect runtime claims. Those claims address the execution environment.
They cannot establish the truth of an answer or the completeness of a report.

The [privacy policy](https://adverserial.ai/privacy) distinguishes confidential
routes from ordinary saved features. Operational samples have a 30-day cleanup
rule. Account, usage, billing and backup records can follow different schedules.
A general promise of zero retention would overstate the documented boundary.
Before considering any provider, require a named route, independent identity
verification, acceptable data handling and a denial when verification is
unavailable. The current local workflow has no need for a new external custodian.
No account, request for inference or private upload was made.
