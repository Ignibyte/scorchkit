# What counts as independent evidence

A manager needs to distinguish the source of an observation, the software
that produced it, the person interpreting it and the issuer vouching for a
specific result. ScorchKit checks those links in the offline control reader.
The design and tests are local. The sources below explain why the checks
matter and do not supply code or run-time dependencies.

## Producer identity and withdrawal

[Microsoft's December 14 incident report](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/)
describes multiple revisions distributed through an established update
channel. A familiar name or a matching version string gives the operator
too little information to recognize a substitution.
[Research and limits](../research/frameworks-and-models.md#microsoft-threat-intelligence)

The host authenticates the publisher and records a stable identity document,
the executable bytes and the rules that were used. It includes the platform
and dependency inventory in that identity document where they affect the
measurement. The host compares those measurements with an independently
reviewed allowlist before accepting the plan. Keep the original bytes and
measurement records in the evidence store. An input document cannot establish
the authenticity of its own hashes.

- [Producer policy](../../src/controls/provenance.rs) binds those three
  measurements to a single ID. The sorted set of approved producers
  participates in the plan digest.
- [Evidence evaluation](../../src/controls/evidence.rs) requires the issuer
  to sign the producer ID along with the plan, control, source and cases.
  A matching producer never substitutes for a signature.
- The host supplies current withdrawals on every replay. The report retains
  the old check, identifies the affected records and marks any dependent
  pass for reassessment. A withdrawal changes the snapshot, invalidating
  earlier Stop and specialist bindings. Failures and conflicts remain visible.
- [Public CLI scenarios](../../tests/cli/controls/provenance.rs) change
  same-version bytes, rules, publisher, revision, key, signature, case list
  and source. They also replay an old Stop after a withdrawal.

## Source identity and opinions

[CSA's ARTEX research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-frameworks-in-the-wi/)
distinguishes visible copies and deployments from independent activity.
The same issue arises when several reviewers summarize one record.
[Research and limits](../research/frameworks-and-models.md#cloud-security-alliance-artex-research-note)

The [source index](../../src/controls/provenance.rs) groups citations by
artifact digest. A matched inventory record alone contributes no observation.
A control test cited by two specialists produces one cited artifact and
two separately attributable opinions. A formal check can cite a primary
artifact and a supporting inventory. Each distinct digest counts once.
Two different files may still describe the same underlying event. The count
measures distinct retained artifacts, never an inferred number of independent
experiments or reviewers. The [saved finding reader](../guide/saved-findings.md#compare-replay-with-coverage)
also distinguishes a replayed decision, a source digest and a current claim.

The [two-opinion CLI scenario](../../tests/cli/controls/provenance.rs) checks
the source index and links in the self-contained HTML export. The result stays
at zero verified controls even when both interpretations agree.

See [the operator procedure](../guide/control-reviews.md#pin-producer-measurements)
for the signed format, trust inputs and replay sequence.
