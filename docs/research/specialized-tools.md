# Specialist tools and external evidence

Reviewed 2026-12-17 against the [local review roadmap](../planning/ROADMAP.md).
Two design checks belong in the foundation. Use synthetic data now and
reserve genuine product cases for the [later product phase](../planning/ROADMAP.md#after-the-foundation).

| Priority | Decision | What the reviewer would learn |
| --- | --- | --- |
| Host qualification, milestone 4 | Rebuild one packaging check from the OrbitCurve comparison | Can a second host find the approved skills and the operations they need? |
| Offline context, milestone 3 | Rebuild a narrow part of CVE triage | Does dated public context help a reviewer prioritize a package finding already in the record? |
| Separate lab proposal only | Defer pktz | Can a Linux operator attribute unexpected traffic to one authorized test process? |
| Outside the review workflow | Decline PoC Index, PRISM, REA, Disrobe, the x64dbg bridge and RF Swift | None establishes application impact or verifies the fix from the retained record. |

**Evidence limits.** This is a document and distribution review. The links identify
the manifests, policies and release listings examined. Release assets, signatures,
runtime claims and platform support remain unverified. No third-party software
was installed or run, no proof-of-concept material was collected and no product
data was sent to providers. License observations report publisher statements.
Any future evaluation needs its own [scope and effect decisions](../../SECURITY.md).
The [host](../architecture/agent.md) can suggest a next step. ScorchKit owns
authorization, evidence and state changes.

## mukul975/cve-mcp-server

**Rebuild only the part that helps reviewers prioritize existing findings.** The
[0.2.0 Python manifest](https://github.com/mukul975/cve-mcp-server/blob/43c33955232306af792806ecee7beafdd1c8600e/pyproject.toml) describes an MCP server that combines
NVD, EPSS, CISA KEV and public proof-of-concept signals, with KEV overriding
the score. Its [security policy](https://github.com/mukul975/cve-mcp-server/blob/43c33955232306af792806ecee7beafdd1c8600e/SECURITY.md) describes outbound HTTPS
requests to external services. Even a single triage request could therefore
disclose an identifier to several providers. The package classifier says MIT
while the referenced [license](https://github.com/mukul975/cve-mcp-server/blob/43c33955232306af792806ecee7beafdd1c8600e/LICENSE) is Apache 2.0. Resolve that discrepancy
before considering distribution.

ScorchKit already correlates [service fingerprints](../architecture/cve-backends.md)
through optional NVD and OSV providers. Separately, its
[offline application pipeline](../architecture/application-supply-chain.md)
checks lockfiles and a specific artifact inventory. Neither question is the
same as deciding which already matched issue to review first.
[FIRST's EPSS](https://www.first.org/epss/) estimates exploitation probability
over the coming 30 days. [CISA's KEV catalog](https://github.com/cisagov/kev-data/blob/main/README.md)
records known exploitation. Neither establishes whether this build is affected.

Compare the same synthetic package findings with and without two dated,
locally supplied advisory snapshots. Record source, digest, date and match
separately. Ask a reviewer to explain any changed priority from those fields.
A stale or missing snapshot must yield an explicit gap. A changed snapshot
must leave earlier decisions replayable and the original
[finding and disposition](../architecture/finding-triage.md) intact.
Keep this only if it improves a documented decision without a provider call,
an automatic severity override or a new MCP server.

## 0xMarcio/pocindex

**Decline the index for finding validation.** The [project description](https://github.com/0xMarcio/pocindex)
identifies a searchable public proof-of-concept index with severity and
advisory context. The [metadata schedule](https://github.com/0xMarcio/pocindex/blob/3516507ec223ef2614343dfeabe3e6ba3484d76d/.github/workflows/sync_metadata.yml)
and [site publication workflow](https://github.com/0xMarcio/pocindex/blob/3516507ec223ef2614343dfeabe3e6ba3484d76d/.github/workflows/site.yml) describe a
changing collection published to GitHub Pages. A schedule cannot establish
completeness or the freshness of any individual entry. The repository
[MIT notice](https://github.com/0xMarcio/pocindex/blob/3516507ec223ef2614343dfeabe3e6ba3484d76d/LICENSE) credits Trickest. It gives no provenance guarantee
for independent linked works.

The useful overlap with the CVE server is advisory context. An indexed link
cannot demonstrate applicability to the reviewed artifact, and a missing link
cannot clear a finding. Keep the [saved review](../guide/saved-findings.md)
independent of the index. Revisit only if a separate advisory dataset with
traceable sources answers a question left open by issuer records. A synthetic
unverified reference must remain a hint with no retrieval, execution or
automatic transition to a validated state.

## NovaCode37/Prism-platform

**Decline the platform for intake.** PRISM is a self-hosted intelligence
dashboard with entity graphs, summaries and reports. Its
[MIT citation metadata](https://github.com/NovaCode37/Prism-platform/blob/635554da86a1e2286dc3fb1171722d5b910e4a1e/CITATION.cff) describes version 2.3.0.
The [2.13.2 release](https://github.com/NovaCode37/Prism-platform/releases/tag/v2.13.2) still carries a
[security support table](https://github.com/NovaCode37/Prism-platform/blob/635554da86a1e2286dc3fb1171722d5b910e4a1e/SECURITY.md) naming 2.8.x and 2.7.x.
Confirm support directly before relying on either document. The policy also
describes third-party lookups and per-principal access controls. The
[Compose manifest](https://github.com/NovaCode37/Prism-platform/blob/635554da86a1e2286dc3fb1171722d5b910e4a1e/docker-compose.yml) includes an optional model service
with a moving image tag.

A graph could explain how two saved observations relate. Live lookups would
add identity data, provider disclosures and another access-control system
to a local review. A graph edge cannot extend engagement scope. Compare a
static rendering of two invented entities against the current
[evidence and correlation records](../architecture/application-security-evidence.md)
only if a reviewer cannot trace a relationship today. Preserve both citations,
show a conflicting edge and forbid lookups or new targets.

## morluto/rea

**Decline the automation host for artifact review.** REA ships a Node.js CLI
and MCP server. Its [7.2.0 package](https://github.com/morluto/rea/blob/b945c9c83362fc49e12082378d09f77b2a386544/package.json) declares MIT and its
[server manifest](https://github.com/morluto/rea/blob/b945c9c83362fc49e12082378d09f77b2a386544/server.json) identifies the npm package `rea-agents`
with stdio transport. The [security model](https://github.com/morluto/rea/blob/b945c9c83362fc49e12082378d09f77b2a386544/SECURITY.md) places trust in
the host account and configured providers. Even static inspection can invoke
an external engine. The optional HTTP transport shares state across sessions
and the project does not claim user isolation there.

The [managed inventory client](../guide/isolated-review.md) can answer a
bounded question about a retained artifact without acquiring child-process
or network access. Giving that client another agent tool catalog would
invalidate those assumptions. Revisit a standalone reader only if an owned
fixture contains a specific component that the current inventory misses.
Require a reproducible, cited difference on the same bytes and an explicit
incomplete result when the fixture is truncated. Keep the broader host out.

## OrbitCurve/firmware-reverse-engineering

**Rebuild the packaging check for host qualification.** The
[Codex](https://github.com/OrbitCurve/firmware-reverse-engineering/blob/e497e7b7b8d79170ad08b4f60b321c8f0a5444fb/plugins/firmware-reverse-engineering/.codex-plugin/plugin.json),
[Claude](https://github.com/OrbitCurve/firmware-reverse-engineering/blob/e497e7b7b8d79170ad08b4f60b321c8f0a5444fb/plugins/firmware-reverse-engineering/.claude-plugin/plugin.json)
and [Factory](https://github.com/OrbitCurve/firmware-reverse-engineering/blob/e497e7b7b8d79170ad08b4f60b321c8f0a5444fb/plugins/firmware-reverse-engineering/.factory-plugin/plugin.json)
manifests declare version 0.2.0 and Apache 2.0. This is a set of host skills.
The [contribution policy](https://github.com/OrbitCurve/firmware-reverse-engineering/blob/e497e7b7b8d79170ad08b4f60b321c8f0a5444fb/CONTRIBUTING.md) distinguishes approved content
hashes and catalog checks from review and runtime checks. Its
[compatibility notes](https://github.com/OrbitCurve/firmware-reverse-engineering/blob/e497e7b7b8d79170ad08b4f60b321c8f0a5444fb/docs/compatibility.md) also distinguish discovery
from execution on each OS. Native Windows and macOS firmware execution
remain unvalidated there.

ScorchKit already binds [specialist assignments](../guide/specialist-review.md)
to skill digests. Its [packaged coordinator](../architecture/agent.md)
still references some retired operations. Independently compare ScorchKit's
own packaged instructions with its [published catalog](../architecture/mcp.md#tools)
and check local specialist discovery separately. On a second host, a changed
skill digest or absent operation must identify the affected step and stop it.
A matching version alone cannot pass that check. Leave firmware workflows,
scripts and third-party prompts outside the package.

## 1-3-7/disrobe

**Decline adoption and implementation study.** The [project description](https://github.com/1-3-7/disrobe)
presents a static artifact analysis suite with a CLI and MCP integration.
The [0.10.6 release](https://github.com/1-3-7/disrobe/releases/tag/v0.10.6) lists native archives and Cosign bundles.
The [license in that tag](https://github.com/1-3-7/disrobe/blob/46dd414ffdf253bed3fc5da35ed42403c34a3af5/LICENSE) says Elastic License 2.0.
The later [project notice](https://github.com/1-3-7/disrobe/blob/96197b022e3e38f7ac28a3a1a29a51ca5d23b6a4/LICENSING.md) asserts that its own
source-available license 1.1 applies to earlier versions too, describes
restrictions on competing development and requires a written license for
commercial use. The [current manifest](https://github.com/1-3-7/disrobe/blob/96197b022e3e38f7ac28a3a1a29a51ca5d23b6a4/Cargo.toml) still lists 0.10.6.
A version string or a signature alone cannot settle the terms.

The possible defensive question is whether a released file contains an
undeclared component. Start with the [artifact inventory](../architecture/application-supply-chain.md)
and [build review](../guide/specialist-review.md) tied to the approved
release. Revisit only after the owner identifies a concrete inventory gap
on a benign package and obtains appropriate clearance for the exact artifact,
intended use and output. No source, design or output reuse is proposed.

## duty1g/x64dbg-mcp-server

**Decline live debugger access for fix review.** This is a native Windows
debugger plugin exposing controls through HTTP MCP. The
[project documentation](https://github.com/duty1g/x64dbg-mcp-server/blob/31c05bc0e3aca39322288bc089d6e2b9062b7141/README.md) describes mandatory bearer
authentication. The [1.9 release](https://github.com/duty1g/x64dbg-mcp-server/releases/tag/v1.9) lists a ZIP, while its
[Zig manifest](https://github.com/duty1g/x64dbg-mcp-server/blob/31c05bc0e3aca39322288bc089d6e2b9062b7141/build.zig.zon) says 1.0.0 and the
[license](https://github.com/duty1g/x64dbg-mcp-server/blob/31c05bc0e3aca39322288bc089d6e2b9062b7141/LICENSE) is MIT. The package version alone would be an
ambiguous way to identify the released binary.

A debugger can expose sensitive process state and change the very behavior
under review. A bearer token authenticates access to the bridge without proving
permission for an individual process or action. The existing
[fix review](../guide/control-reviews.md) needs a result tied to a revision
and an independent reviewer. If a later case needs desktop evidence, test a
redacted synthetic observation offline. Reject a foreign revision and retain
a missing issuer as an open gap.

## PentHertz/RF-Swift

**Decline the lab environment for application review.** RF Swift
[describes](https://github.com/PentHertz/RF-Swift/blob/83a82c4d602f20c5b5d21c66dc3b4d8f219fbc25/README.md) container and Nix environments for radio and
hardware tools. The [4.1.1 distribution](https://github.com/PentHertz/RF-Swift/releases/tag/v4.1.1) includes platform packages
and checksum lists. The launcher has a [GPL v3 license file](https://github.com/PentHertz/RF-Swift/blob/83a82c4d602f20c5b5d21c66dc3b4d8f219fbc25/LICENSE).
The [images submodule](https://github.com/PentHertz/RF-Swift/blob/83a82c4d602f20c5b5d21c66dc3b4d8f219fbc25/.gitmodules) points to a separate repository.
Verifying a launcher package would leave the image contents, tool terms
and device permissions to qualify independently.

The [supply-chain boundary](../architecture/application-supply-chain.md)
already accepts a local OCI archive or layout and excludes runtime sockets
and remote image names. If a hardware team needs a release inventory,
first compare a synthetic offline OCI artifact with its expected package
list through that path. Reopen only for a specified missing artifact type
and a separate owner for device access. Inventory review needs no radio
or hardware effects.

## immanuwell/pktz

**Defer a standalone Linux lab comparison.** This Go and eBPF monitor
publishes [0.3.0 binaries](https://github.com/immanuwell/pktz/releases/tag/0.3.0) for Linux amd64, arm64 and armv7
under an [MIT notice](https://github.com/immanuwell/pktz/blob/af88e4206a3ac746a185b46cee2351731621c89d/LICENSE). Its [documentation](https://github.com/immanuwell/pktz/blob/af88e4206a3ac746a185b46cee2351731621c89d/README.md)
describes timestamped process and connection records in newline-delimited
JSON every 500 milliseconds. It warns that reduced privileges can obscure
other users' connections. The [Go module](https://github.com/immanuwell/pktz/blob/af88e4206a3ac746a185b46cee2351731621c89d/go.mod) declares Go 1.26.2,
a stricter build baseline than the README's 1.22 minimum.

ScorchKit's [application traffic evidence](../architecture/application-dast.md)
can show a method and route, while [process ownership](../architecture/executor.md)
bounds child lifetimes. Neither by itself attributes every connection to a
process. Host-wide observation risks collecting unrelated identifiers and
destinations. The isolated review client has no such authority.

Only revisit if a lab owner needs that attribution and can isolate a disposable
Linux guest with no unrelated workloads. Compare synthetic records for two
loopback processes against an independent event log. Include a short-lived
connection, a reused process ID and an interrupted observation. Require
explicit uncertainty for missed events, bounded redacted output and verified
cleanup. Reject any design that treats an empty sample as proof of no traffic
or requires elevated monitoring in the review host.
