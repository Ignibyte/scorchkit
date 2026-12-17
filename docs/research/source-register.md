# Source register

[Decision guide](README.md) · 2026-12-17 · ★ indicates an original priority.

The [foundation backlog](../planning/FOUNDATION.md) maps all decisions to
required work, a reopening condition or an exclusion. The table retains the
initial research categories. [Both standalone trials](standalone-decisions.md)
ended in exclusion for the current deployment. ECC's separate host design
was incorporated in [release checks](../architecture/host-readiness.md).

Project names link to the assessment. Snapshot links identify a reproducible
GitHub tree for each accessible repository, using the default branch through
18:00 UTC on December 17. Dates use UTC. Individual citations identify the
specific files inspected and take precedence when snapshots differ. A release
is the first published, non-draft, non-prerelease entry before the cutoff in
the first 20 release records returned. A dash means none in that sample.
Dates and tags do not establish stability, maintenance or artifact identity.

The license column records GitHub's repository classification only. Check
actual terms and bundled dependencies separately. OpenShell redirects to
`ai-openshell/openshell`. The Vetto assessment uses archived package evidence.
The ECC decision covers its host design. Its separate AgentShield package is
covered by a [separate configuration trial](agentshield-trial.md).

| Project and assessment | Decision | Snapshot and date | Sampled release and date | License hint |
|---|---|---|---|---|
| [loophalt/loophalt](agent-safety.md#loophaltloophalt) | Defer | [8cfa15ce54](https://github.com/loophalt/loophalt/tree/8cfa15ce542469d32709dd638123663b3a01164c) 2026-12-17 | [v1.4.0](https://github.com/loophalt/loophalt/releases/tag/v1.4.0) 2026-12-01 | MIT |
| [cloudflare/security-audit-skill](code-audit.md#cloudflaresecurity-audit-skill) ★ | Rebuild | [ff8913ca90](https://github.com/cloudflare/security-audit-skill/tree/ff8913ca900023b4b50b7d0db54fb9c321d7d29f) 2026-12-17 | — | MIT |
| [openai/codex-security](code-audit.md#openaicodex-security) ★ | Defer | [3704d8f0e1](https://github.com/openai/codex-security/tree/3704d8f0e10a99b323d539e60cff59d85feaa715) 2026-12-17 | [npm-v0.14.1](https://github.com/openai/codex-security/releases/tag/npm-v0.14.1) 2026-12-16 | Apache-2.0 |
| [mschwarzl/flawrence](code-audit.md#mschwarzlflawrence) ★ | Defer | [bf4f71e037](https://github.com/mschwarzl/flawrence/tree/bf4f71e0374f4649bbb27ca78e3339893ea88e3e) 2026-12-03 | [v0.1.0](https://github.com/mschwarzl/flawrence/releases/tag/v0.1.0) 2026-11-29 | MIT |
| [google/mantis](code-audit.md#googlemantis) ★ | Defer | [8a3dcf50b9](https://github.com/google/mantis/tree/8a3dcf50b91b104abfb2000ade5e4c386c349491) 2026-12-17 | — | Apache-2.0 |
| [gadievron/raptor](code-audit.md#gadievronraptor) ★ | Rebuild | [e43f232c04](https://github.com/gadievron/raptor/tree/e43f232c04cbcba1a1a9676ce15aef7d347ceb4f) 2026-12-16 | [v3.1.0](https://github.com/gadievron/raptor/releases/tag/v3.1.0) 2026-09-07 | Review terms |
| [nealbridges/VulnHunter](code-audit.md#nealbridgesvulnhunter) | Rebuild | [273acbab4b](https://github.com/nealbridges/VulnHunter/tree/273acbab4b1cef27acd7ed9237c2dcfe7863f9eb) 2026-11-27 | — | Apache-2.0 |
| [Kritt-ai/open-kritt](code-audit.md#kritt-aiopen-kritt) | Rebuild | [ab240adc8d](https://github.com/Kritt-ai/open-kritt/tree/ab240adc8d5731a45f8a8218ff03a6a3ac382e6e) 2026-10-28 | [v1.4.1](https://github.com/Kritt-ai/open-kritt/releases/tag/v1.4.1) 2026-08-16 | AGPL-3.0 |
| [elementalsouls/Claude-BugHunter](code-audit.md#elementalsoulsclaude-bughunter) | Decline | [884d37270e](https://github.com/elementalsouls/Claude-BugHunter/tree/884d37270e5e5ed46deaa917921a3ce2db2d0d4c) 2026-12-17 | [v2.1.1](https://github.com/elementalsouls/Claude-BugHunter/releases/tag/v2.1.1) 2026-12-15 | MIT |
| [usestrix/strix](frameworks-and-models.md#usestrixstrix) ★ | Rebuild | [9ae36aca3a](https://github.com/usestrix/strix/tree/9ae36aca3a71f78928dac840468d507785d843b3) 2026-12-16 | [v1.8.1](https://github.com/usestrix/strix/releases/tag/v1.8.1) 2026-12-11 | Apache-2.0 |
| [LumosLab-Innovation/OpenHunterAI](frameworks-and-models.md#lumoslab-innovationopenhunterai) ★ | Rebuild | [53dc2756d4](https://github.com/LumosLab-Innovation/OpenHunterAI/tree/53dc2756d4ae3299730cab5c3b2edb965194d46d) 2026-10-23 | — | Review terms |
| [kabiri-labs/rcekit](frameworks-and-models.md#kabiri-labsrcekit) ★ | Decline | [4d87491300](https://github.com/kabiri-labs/rcekit/tree/4d874913003d68975c63b90d484a995bf0db0349) 2026-12-04 | [v3.20.0](https://github.com/kabiri-labs/rcekit/releases/tag/v3.20.0) 2026-12-05 | MIT |
| [samugit83/redamon](frameworks-and-models.md#samugit83redamon) | Rebuild | [29bce24f47](https://github.com/samugit83/redamon/tree/29bce24f474244bea5dab0208ac6082fb9249302) 2026-12-11 | [v8.0.0](https://github.com/samugit83/redamon/releases/tag/v8.0.0) 2026-11-28 | MIT |
| [1N3/Sn1per](frameworks-and-models.md#1n3sn1per) | Decline | [0e1cbf4155](https://github.com/1N3/Sn1per/tree/0e1cbf4155660901d69f0301161f2b92981e7246) 2026-11-23 | [v9.2](https://github.com/1N3/Sn1per/releases/tag/v9.2) 2023-07-29 | Review terms |
| [guardana/guardana](agent-safety.md#guardanaguardana) ★ | Trial | [9b449e325b](https://github.com/guardana/guardana/tree/9b449e325b305b7b0949c1be672bb61f36b326c9) 2026-12-16 | [v1.7.2](https://github.com/guardana/guardana/releases/tag/v1.7.2) 2026-12-17 | Apache-2.0 |
| [humanbound/humanbound](agent-safety.md#humanboundhumanbound) | Defer | [a2113f8907](https://github.com/humanbound/humanbound/tree/a2113f8907c866ee9f45bec718a46b51396969fe) 2026-12-17 | [v2.17.0](https://github.com/humanbound/humanbound/releases/tag/v2.17.0) 2026-12-10 | Apache-2.0 |
| [NVIDIA/OpenShell](agent-safety.md#nvidiaopenshell) | Defer | [e3a752827b](https://github.com/ai-openshell/openshell/tree/e3a752827b8b9e517cd4ea49fd702d6095249b59) 2026-12-17 | [v0.1.13](https://github.com/ai-openshell/openshell/releases/tag/v0.1.13) 2026-12-16 | Apache-2.0 |
| [shleder/vetto](agent-safety.md#shledervetto) | Decline | [Unavailable](https://github.com/shleder/vetto) | [Crate 0.6.5](https://docs.rs/crate/vetto/0.6.5) | See source note |
| [OWASP/MCP-Taxonomy](agent-safety.md#owaspmcp-taxonomy) | Reference | [b973c6db65](https://github.com/OWASP/MCP-Taxonomy/tree/b973c6db65fcb44964b7e8fe21de7853f8a26b9e) 2026-09-06 | — | GPL-3.0 |
| [mukul975/cve-mcp-server](specialized-tools.md#mukul975cve-mcp-server) ★ | Rebuild | [d666bac374](https://github.com/mukul975/cve-mcp-server/tree/d666bac3743574cecc98bcbf524558c2bf0d8e61) 2026-06-22 | [v0.2.0](https://github.com/mukul975/cve-mcp-server/releases/tag/v0.2.0) 2026-06-22 | Apache-2.0 |
| [0xMarcio/pocindex](specialized-tools.md#0xmarciopocindex) ★ | Decline | [3516507ec2](https://github.com/0xMarcio/pocindex/tree/3516507ec223ef2614343dfeabe3e6ba3484d76d) 2026-12-17 | — | MIT |
| [NovaCode37/Prism-platform](specialized-tools.md#novacode37prism-platform) | Decline | [635554da86](https://github.com/NovaCode37/Prism-platform/tree/635554da86a1e2286dc3fb1171722d5b910e4a1e) 2026-12-11 | [v2.13.2](https://github.com/NovaCode37/Prism-platform/releases/tag/v2.13.2) 2026-12-11 | MIT |
| [morluto/rea](specialized-tools.md#morlutorea) | Decline | [2a5d7e5](https://github.com/morluto/rea/tree/2a5d7e5ba06340d865d36b7d9572e057db462394) 2026-12-17 | [rea-agents-7.2.0](https://github.com/morluto/rea/releases/tag/rea-agents-7.2.0) 2026-12-17 | MIT |
| [OrbitCurve/firmware-reverse-engineering](specialized-tools.md#orbitcurvefirmware-reverse-engineering) | Rebuild | [e497e7b7b8](https://github.com/OrbitCurve/firmware-reverse-engineering/tree/e497e7b7b8d79170ad08b4f60b321c8f0a5444fb) 2026-10-13 | — | Apache-2.0 |
| [1-3-7/disrobe](specialized-tools.md#1-3-7disrobe) | Decline | [96197b022e](https://github.com/1-3-7/disrobe/tree/96197b022e3e38f7ac28a3a1a29a51ca5d23b6a4) 2026-11-23 | [v0.10.6](https://github.com/1-3-7/disrobe/releases/tag/v0.10.6) 2026-09-15 | Review terms |
| [duty1g/x64dbg-mcp-server](specialized-tools.md#duty1gx64dbg-mcp-server) | Decline | [cdca5f0364](https://github.com/duty1g/x64dbg-mcp-server/tree/cdca5f0364f059bbb0617afcc126439867a5ffa3) 2026-11-25 | [v1.9](https://github.com/duty1g/x64dbg-mcp-server/releases/tag/v1.9) 2026-11-22 | MIT |
| [PentHertz/RF-Swift](specialized-tools.md#penthertzrf-swift) | Decline | [52c5281099](https://github.com/PentHertz/RF-Swift/tree/52c5281099878528698dc42eb29803e6b2cec356) 2026-12-01 | [v4.1.1](https://github.com/PentHertz/RF-Swift/releases/tag/v4.1.1) 2026-11-12 | GPL-3.0 |
| [immanuwell/pktz](specialized-tools.md#immanuwellpktz) | Defer | [e580e7e333](https://github.com/immanuwell/pktz/tree/e580e7e3339635e3e6cd9a11e174f38ccc3ccb09) 2026-08-25 | [0.3.0](https://github.com/immanuwell/pktz/releases/tag/0.3.0) 2026-04-23 | MIT |
| [affaan-m/ECC](agent-safety.md#affaan-mecc) | Rebuild | [9e53ecea64](https://github.com/affaan-m/ECC/tree/9e53ecea6400ec3ded1c1dfeaff1a88ed7b50b79) 2026-12-17 | [v2.2.3](https://github.com/affaan-m/ECC/releases/tag/v2.2.3) 2026-10-01 | MIT |

## Reports and vendor references

| Assessment | Decision | Primary source |
|---|---|---|
| [Microsoft Threat Intelligence](frameworks-and-models.md#microsoft-threat-intelligence) | Reference | [December 14 incident report](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) |
| [Cloud Security Alliance ARTEX research note](frameworks-and-models.md#cloud-security-alliance-artex-research-note) | Reference | [November 16 research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-frameworks-in-the-wi/) |
| [Cantina Apex Flash](frameworks-and-models.md#cantina-apex-flash) | Defer | [Cantina product page](https://www.cantina.security/apex-flash) |
| [Confidential inference and ACK](frameworks-and-models.md#confidential-inference-and-ack) | Defer | [https://adverserial.ai/](https://adverserial.ai/) |
