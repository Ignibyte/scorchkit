# Code audit and review tools

**Decision for the local beta, 2026-12-17.** Keep the current review host.
Use synthetic evidence for the [foundation](../planning/FOUNDATION.md).
Start with RAPTOR's distinction between
repeatable decisions and known gaps. It can improve the next review with the
records already available.

| Priority | Project | Review stage | Decision | Question for ScorchKit |
|---|---|---|---|---|
| First | RAPTOR ★ | Replay | Rebuild principle independently | Did we reproduce a decision that still leaves a known gap? |
| First | VulnHunter | Fix review | Rebuild principle independently | Which parts of a repair claim did the verifier check? |
| Next | Cloudflare security-audit-skill | Reassignment | Rebuild principle independently | Can the next reviewer account for a disputed earlier opinion? |
| Next | Open Kritt | Handoff | Rebuild principle independently | Will a recipient recognize an incomplete record? |
| Conditional | Codex Security | Triage | Defer | Do ambiguous duplicates materially slow case review? |
| Conditional | Flawrence | Interruption | Defer | Does loss of model context cause repeated work? |
| Conditional | Mantis | Review accounting | Defer | Is shared context confused with independent inspection? |
| Outside scope | Claude-BugHunter | Planning | Decline | Can prior outcomes ever excuse a required case? |

★ marks the operator's interest. Priority reflects fit with the
[roadmap](../planning/ROADMAP.md). Each proposed check below uses synthetic
records. The [real product trial](../planning/LOCAL-BETA.md) still needs its
own evidence.

This assessment draws on public GitHub project descriptions, license files,
source and tests. Each revision link opens the README at the inspected commit.
High confidence means the implementation or schema and corresponding test
assertions agree on the stated behavior. The review involved no installations,
test runs, model calls or performance measurements. License labels describe
the files inspected. The proposals require no third-party implementation,
instructions or fixtures.

## gadievron/raptor

Security research framework · Replay and evidence quality · [e43f232c](https://github.com/gadievron/raptor/blob/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f/README.md) · [MIT](https://github.com/gadievron/raptor/blob/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f/LICENSE) · High confidence

**Track replay agreement and unresolved gaps separately.** RAPTOR provides
an [offline receipt evaluator](https://github.com/gadievron/raptor/blob/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f/core/audit/corpus/receipt_replay.py#L67-L109).
It applies the current decision rule to saved inputs, compares the resulting
status and reason with an expected decision, and records whether a separately
labeled positive case went unrecognized. The
[regression test](https://github.com/gadievron/raptor/blob/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f/core/audit/corpus/tests/test_receipt_replay.py#L11-L34)
expects **seven matching decisions and one known gap**. Removing supporting
records causes a saved expectation to fail. Those numbers describe a fixture,
so they cannot estimate detection rates.

A second useful check concerns mixed authorship. The
[provenance reader](https://github.com/gadievron/raptor/blob/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f/core/artifacts/provenance.py#L270-L309)
treats a list with an unstamped element as untrusted, even alongside stamped
records. Its [mixed-list tests](https://github.com/gadievron/raptor/blob/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f/core/artifacts/tests/test_mixed_provenance.py)
include empty inputs. A stamp alone cannot authenticate a reviewer. RAPTOR
also documents [different protections across entry points](https://github.com/gadievron/raptor/blob/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f/README.md#L116-L149)
and [separate component terms](https://github.com/gadievron/raptor/blob/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f/THIRD_PARTY_NOTICES.md).
Embedding its runner would add another authority and process boundary.

**Acceptance check.** Replay the [saved review](../../tests/fixtures/reviews/checked.json)
twice through [review-findings](../guide/saved-findings.md). Record agreement
on both case states in one column and the outstanding request for context
in another. Both runs should agree and the request should remain open.
Then add a favorable model opinion to a synthetic control review with missing
issuer evidence. The opinion must add no control coverage. A private
comparison sheet is sufficient for this trial.

## nealbridges/VulnHunter

Agent skill suite and batch runner · Fix review · [273acbab](https://github.com/nealbridges/VulnHunter/blob/273acbab4b1cef27acd7ed9237c2dcfe7863f9eb/README.md) · [Apache-2.0](https://github.com/nealbridges/VulnHunter/blob/273acbab4b1cef27acd7ed9237c2dcfe7863f9eb/LICENSE) · High confidence

**List the limits of each repair claim.** This
[fork separates repair from read-only verification](https://github.com/nealbridges/VulnHunter/blob/273acbab4b1cef27acd7ed9237c2dcfe7863f9eb/README.md#L115-L127).
Its [verification record](https://github.com/nealbridges/VulnHunter/blob/273acbab4b1cef27acd7ed9237c2dcfe7863f9eb/vulnhunter-agent/verify_disposition.schema.json#L75-L134)
separates the overall verdict from individual checks, supports partial and
inconclusive outcomes, and distinguishes an unanswered check from one that
does not apply. The
[revision tests](https://github.com/nealbridges/VulnHunter/blob/273acbab4b1cef27acd7ed9237c2dcfe7863f9eb/vulnhunter-agent/tests/test_verify_disposition_schema.py#L139-L148)
accept a short or even absent commit identifier. That evidence falls short of
ScorchKit's exact revision requirement. The verifier's static assessment
also cannot attest to runtime behavior.

**Acceptance check.** Use the existing [signed fix review](../guide/control-reviews.md#independently-review-a-recorded-change)
with a synthetic change and a separate unresolved control. Have the closing
reviewer identify the exact claim, the independent check and the remaining
question. The author's own confirmation must leave verification open. An
independent confirmation can support the change alone. A later failed check
must reopen it. No extra formal control or new verifier role is necessary.

## cloudflare/security-audit-skill

Coding-agent skill with local validators · Reviewer handoff · [ff8913ca](https://github.com/cloudflare/security-audit-skill/blob/ff8913ca900023b4b50b7d0db54fb9c321d7d29f/README.md) · [MIT](https://github.com/cloudflare/security-audit-skill/blob/ff8913ca900023b4b50b7d0db54fb9c321d7d29f/LICENSE) · High confidence

**Retain the reason for a second opinion.** In the
[six-phase workflow](https://github.com/cloudflare/security-audit-skill/blob/ff8913ca900023b4b50b7d0db54fb9c321d7d29f/README.md#L90-L99), the
[coverage validator](https://github.com/cloudflare/security-audit-skill/blob/ff8913ca900023b4b50b7d0db54fb9c321d7d29f/skills/security-audit/validate-coverage-ledger.cjs#L639-L726)
checks ordering of archived attempts, a reassignment reason and separation
of prior owners and their check artifacts. The
[reassignment tests](https://github.com/cloudflare/security-audit-skill/blob/ff8913ca900023b4b50b7d0db54fb9c321d7d29f/skills/security-audit/validate-coverage-ledger.test.cjs#L626-L762)
allow sharing within an attempt and challenge reuse across attempts.
The same suite [accepts an empty ledger](https://github.com/cloudflare/security-audit-skill/blob/ff8913ca900023b4b50b7d0db54fb9c321d7d29f/skills/security-audit/validate-coverage-ledger.test.cjs#L234-L251).
Well-formed assignments alone cannot establish complete scope.

ScorchKit's [specialist round](../guide/specialist-review.md) already binds
the assignment to the evidence and skill bytes. It permits one artifact to
inform several questions. The host still has to retain earlier rounds and
authenticate distinct people or sessions.

**Acceptance check.** On a disputed SESSION opinion, retain the original
round, record why a second opinion is needed and open a fresh round. The
old reply must fail against the new assignment. Give an independent reader
the two private records and a separately retained list of expected round
digests. Omitting the disputed round must be detectable from that list.
The CLI alone cannot detect the omission.

## Kritt-ai/open-kritt

Self-hosted workflow platform · Export and handoff · [ab240adc](https://github.com/Kritt-ai/open-kritt/blob/ab240adc8d5731a45f8a8218ff03a6a3ac382e6e/README.md) · [AGPL-3.0](https://github.com/Kritt-ai/open-kritt/blob/ab240adc8d5731a45f8a8218ff03a6a3ac382e6e/LICENSE) · High confidence

**Flag incomplete records at handoff.** The
[exporter](https://github.com/Kritt-ai/open-kritt/blob/ab240adc8d5731a45f8a8218ff03a6a3ac382e6e/backend/src/lib/findingExport.js#L250-L286)
derives completeness from scan status and warns readers when a scan
stopped or failed. Its [export tests](https://github.com/Kritt-ai/open-kritt/blob/ab240adc8d5731a45f8a8218ff03a6a3ac382e6e/backend/test/findingExport.test.js#L172-L258)
cover active formatting, local paths, partial results and size limits.
The [sharing manifest](https://github.com/Kritt-ai/open-kritt/blob/ab240adc8d5731a45f8a8218ff03a6a3ac382e6e/backend/src/lib/findingExport.js#L316-L349)
intentionally omits the repository commit and scope. A completed export
therefore cannot establish provenance on its own. The platform's workflow
service and archive format add little to a local read-only report.

**Acceptance check.** Compare two private handoffs with identical finding
counts. One has an outstanding page. The other has all pages but an
interrupted panel. The [saved findings reader](../guide/saved-findings.md)
must reject the first input. The second handoff should identify the pending
roles alongside the complete source count. Keep exact revision and evidence
digests in the private record. Check the redacted copy for seeded local paths.

## openai/codex-security

CLI, SDK and host integration · Triage · [3704d8f0](https://github.com/openai/codex-security/blob/3704d8f0e10a99b323d539e60cff59d85feaa715/README.md) · [Apache-2.0](https://github.com/openai/codex-security/blob/3704d8f0e10a99b323d539e60cff59d85feaa715/LICENSE) · High confidence

**Defer.** The [saved-scan workflow](https://github.com/openai/codex-security/blob/3704d8f0e10a99b323d539e60cff59d85feaa715/sdk/typescript/docs/findings-service.md#L161-L194)
retains original findings and stores associations separately. A refusal can
leave the command successful with unresolved pairs. The
[grouping logic](https://github.com/openai/codex-security/blob/3704d8f0e10a99b323d539e60cff59d85feaa715/sdk/typescript/src/deduplication/deduplication.ts#L98-L149)
accounts for conflicting pairs. Tests cover
[conflicting links](https://github.com/openai/codex-security/blob/3704d8f0e10a99b323d539e60cff59d85feaa715/sdk/typescript/tests-ts/finding-deduplication.test.ts#L308-L367)
and [partial success after retry](https://github.com/openai/codex-security/blob/3704d8f0e10a99b323d539e60cff59d85feaa715/sdk/typescript/tests-ts/finding-deduplication.test.ts#L807-L855).
This is useful when large reviews contain repeated reports. The SDK's
[local review still needs a model provider](https://github.com/openai/codex-security/blob/3704d8f0e10a99b323d539e60cff59d85feaa715/sdk/typescript/docs/findings-service.md#L34-L44).
Using it as the offline reader would change the privacy and availability
contract for operators.

**Revisit when** a timed review of saved findings shows substantial duplicate
triage. Compare the [current per-ID review](../guide/saved-findings.md) with
a private advisory grouping of three invented cases. Suggest A with B and
B with C while a reviewer declines to decide A with C. No group may imply
A and C are duplicates. Preserve all three IDs, evidence digests and decisions.
Measure reviewer time and incorrect joins against a human answer key before
considering a separately authorized host tool.

## mschwarzl/flawrence

Rust agent runner · Interrupted review · [bf4f71e0](https://github.com/mschwarzl/flawrence/blob/bf4f71e0374f4649bbb27ca78e3339893ea88e3e/README.md) · [MIT](https://github.com/mschwarzl/flawrence/blob/bf4f71e0374f4649bbb27ca78e3339893ea88e3e/LICENSE) · High confidence

**Defer.** Flawrence's [checkpoint design](https://github.com/mschwarzl/flawrence/blob/bf4f71e0374f4649bbb27ca78e3339893ea88e3e/docs/context-checkpoints.md#L24-L49)
retains a bounded model summary, child status and a separate copy of the full
conversation. The [save operation](https://github.com/mschwarzl/flawrence/blob/bf4f71e0374f4649bbb27ca78e3339893ea88e3e/lib/flawrence-task/src/checkpoint.rs#L158-L217)
checks permissions for both artifacts and replaces the working history only
after writing both. Its [failure tests](https://github.com/mschwarzl/flawrence/blob/bf4f71e0374f4649bbb27ca78e3339893ea88e3e/lib/flawrence-task/src/checkpoint.rs#L364-L457)
cover collisions and interrupted persistence. Storing entire conversations
would expand the private data requiring protection. A summary can also omit
a dissenting opinion.

**Revisit when** operators can show work lost during context changes despite
the [existing stop record](../guide/control-reviews.md#connect-codex-stop-events).
Try reconstructing pending assignments and outstanding disputes from the
pinned request, replies and checkpoint alone. Interrupt after two replies.
Reconstruction must retain both and identify the remaining work without
rerunning a reviewer or turning a terminal stop into permission to continue.
If this succeeds, there is no reason to archive model conversations.

## google/mantis

Agent skills and reference runner · Review accounting · [8a3dcf50](https://github.com/google/mantis/blob/8a3dcf50b91b104abfb2000ade5e4c386c349491/README.md) · [Apache-2.0](https://github.com/google/mantis/blob/8a3dcf50b91b104abfb2000ade5e4c386c349491/LICENSE) · High confidence

**Defer.** Mantis [reconstructs inherited file reads](https://github.com/google/mantis/blob/8a3dcf50b91b104abfb2000ade5e4c386c349491/reference/main.py#L388-L446)
when a workflow resumes after earlier stages supplied context to a later
reviewer. Its [resume tests](https://github.com/google/mantis/blob/8a3dcf50b91b104abfb2000ade5e4c386c349491/reference/tests/test_resume_inherited_stem_coverage.py#L137-L365)
distinguish starting the later stage from pausing before it and cover stale
state, failed reads and double counting. This measures available context.
It cannot establish that two specialists independently examined the file.
The [maintainers also flag generated-code execution and incomplete live CI validation](https://github.com/google/mantis/blob/8a3dcf50b91b104abfb2000ade5e4c386c349491/README.md#L3-L32).
The beta has no need for that runner.

**Revisit when** several sessions share prepared evidence and the host
cannot distinguish distribution from review. Give two roles the same
approved artifact, collect one reply and replay after restart. The report
must still show one distinct artifact, one opinion and one outstanding role
among the pair. The [assignment record](../guide/specialist-review.md)
already provides the information to make this comparison.

## elementalsouls/Claude-BugHunter

Multi-host skill bundle and automation engine · Planning · [884d3727](https://github.com/elementalsouls/Claude-BugHunter/blob/884d37270e5e5ed46deaa917921a3ce2db2d0d4c/README.md) · [MIT](https://github.com/elementalsouls/Claude-BugHunter/blob/884d37270e5e5ed46deaa917921a3ce2db2d0d4c/LICENSE) for code · [CC BY 4.0](https://github.com/elementalsouls/Claude-BugHunter/blob/884d37270e5e5ed46deaa917921a3ce2db2d0d4c/LICENSE-CONTENT) for content · High confidence

**Decline.** The [history mechanism](https://github.com/elementalsouls/Claude-BugHunter/blob/884d37270e5e5ed46deaa917921a3ce2db2d0d4c/engine/memory.py#L249-L292)
can skip future work after repeated negative observations for a similar
technology stack and issue category. Its
[exclusion tests](https://github.com/elementalsouls/Claude-BugHunter/blob/884d37270e5e5ed46deaa917921a3ce2db2d0d4c/engine/test_ledger_negatives_hunted_only.py#L45-L82)
separate refused and skipped items from attempted work.
A [repeat-report test](https://github.com/elementalsouls/Claude-BugHunter/blob/884d37270e5e5ed46deaa917921a3ce2db2d0d4c/engine/test_ledger_observations.py#L9-L20)
also checks that reissuing one report cannot multiply observations. Those
are useful safeguards within that design. Historical similarity still
cannot decide whether a case applies to a new plan. The project separates
[code and content licensing](https://github.com/elementalsouls/Claude-BugHunter/blob/884d37270e5e5ed46deaa917921a3ce2db2d0d4c/README.md#L337-L342).

**Boundary check.** Repeat one synthetic report and introduce a second
project with the same stack. The original case count should be stable.
Every applicable control in the second project must start without credit
from the first. Retain explicit exclusions, [engagement enforcement](../../SECURITY.md)
and independent case evidence. Historical frequency should carry no authority
to suppress required review.
