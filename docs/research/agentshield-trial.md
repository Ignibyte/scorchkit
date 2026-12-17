# AgentShield on synthetic host configuration

**Final outcome** — [Excluded from the current deployment](standalone-decisions.md#agentshield-and-the-review-host).
The first trial below records the evidence that led to the follow-up.

**Initial decision · 2026-12-17** — Keep the static reader available for a later host
comparison. It distinguished an overlapping permission from a disjoint pair.
It also scored an empty directory and a discovered comment-only file equally.
A manager needs an inventory of the expected files, the observed file count
and each applicable finding before drawing a conclusion.

## Observed results

Two fresh containers ran the final six cases each. The file counts, finding IDs,
scores, exit status and JSON byte counts matched across repetitions. Each
command exited **0** in the default reporting mode.

| Synthetic input | Files read according to report | Findings | Score | JSON bytes |
|---|---:|---:|---:|---:|
| Empty directory | 0 | 0 | 100 | 9,765 |
| Project `.mcp.json` with an empty server map | 1 | 0 | 100 | 11,085 |
| Comment only in `.codex/config.toml` | 1 | 0 | 100 | 10,833 |
| Same path with `approval_policy = "on-request"` | 1 | 1 | 99 | 11,736 |
| Claude settings with two disjoint read permissions | 1 | 6 | 94 | 13,742 |
| Same settings with a read permission in both lists | 1 | 7 | 93 | 14,206 |

In the Claude pair the allow list contained `Read(notes.txt)`. The deny list
contained `Read(draft.txt)` in the first file and `Read(notes.txt)` in the
second. Five general deny-list suggestions and a missing-hook suggestion were
common to both. Only the second had the contradiction finding. Its evidence
included the literal permission, which is a reason to keep raw reports private.

The Codex finding reported the presence of a project policy key. With an empty
home and no connected host, this experiment cannot show a change to effective
permissions. Likewise an empty server map proves discovery only. Neither
fixture established skill availability, hook trust or MCP behavior.

## Trial boundary

The [ECC assessment](agent-safety.md#agentshield) links to the package source,
discovery tests and relevant rule. Acquisition used the
[npm release record](https://registry.npmjs.org/ecc-agentshield/1.6.0) for
`ecc-agentshield@1.6.0` in a separate container with lifecycle scripts,
funding requests and audit disabled. The npm lock contained 61 packages with
SHA-512 integrity entries from the npm registry. The main entry matched
registry metadata. No independent signing or build verification was performed.

Each disposable run used Node 22.24.0, a fresh empty home and
`agentshield scan --path FIXTURE_DIRECTORY --format json` through the package
entry point. The two Claude paths pointed directly at the artificial
`.claude` directories. Other paths were the artificial project roots. No
agent, hook execution mode, online lookup, model, fix, plug-in or external
rule was requested. No user files, credentials, project mounts or Docker socket
were available. Network was disabled. The container used UID 65534, no Linux
capabilities, a read-only root, a 160 MiB temporary filesystem, one CPU, 384 MiB
of memory, a 48-process ceiling and a 45-second batch timeout. The six-case
batches took about 0.75 and 0.69 seconds including container startup. These
are local observations on tiny files. No installation persisted on the host.

| Identifier | Recorded value |
|---|---|
| Node image digest | `sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070` |
| Generated package lock SHA-256 | `991e2626cef8b21b6e8397109872592bd7b09d779c0155f1ffe3c9c35103e72e` |
| CLI distribution integrity | `sha512-lpeHG96DtEn7ofq7Iiyvq29piQOwParaiZOdDB206i4ZeCL4yjwT6xN5BSGI4yhCEAN0eO0f9F9hxHLBuRqf/g==` |

**Admission still requires** a reviewed dependency lock, an independently
verified distribution, a file-by-file coverage comparison against the intended
host and limits on captured output. Discard a grade with no inventory. Keep
actual host authorization decisions with ScorchKit and the host.
