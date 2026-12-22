# Blue Team acceptance for the local 1.3.16 candidate

On 22 December 2026 the review used fictional records, a private local
Docker server and disposable homes. The measurements apply to the
exact archive below. Keep the signed 1.2 channel and real application
decisions separate. See the [delivery order](intake/INTAKE-blue-team-review.md)
and [qualification procedure](../../integrations/project/README.md).

## Candidate identity

| Artifact | SHA-256 |
|---|---|
| Offline archive | `6027dd80e4d2b822532a3761d1f6c4c8c471afd94df3286004ad23677c7b38b8` |
| ARM64 launcher | `18a03bc097d8c729967f8c8632b522c4bc7ce5a0bc0c07a855aba3526192f6cb` |
| Private fictional-acceptance.json | `1a74f549b08f4333e4f3fd20a28d60a1dc43a15a5fcf13fecc4997cdfc3c6df9` |
| B16 archived worktree | `6fb58a2ae6e361cb0f8e6702ca26ee266094a7f156ece65cc9861d7761ef22a4` |
| B17 archived worktree | `43c064df944a19847f9db7e72212b446ed2b74a670de342302e852fc17e28e5e` |
| B18 pending handoff, pilot-pending.json | `c98fd44cf7fc0a9144f4983c0c1c46fc5b1e77bdf28d2b55b1be1cad0ae66778` |

| Image | Linux ARM64 content ID | Compressed payload SHA-256 |
|---|---|---|
| builder | `sha256:88404bac7fc39ad1e3df078a056aa95e4494e79a25bcf3c5d41e510ec2b64cd8` | `d508a6a12cca071ca76f2846796d681edf6441a7741cf3f6ce7867dd24e02c87` |
| database | `sha256:08e623be964fa88d94dff9316c959da2f98f16fb22f05d81aad235cdef44fb0f` | `27bcf4cd949cdd0998f8e81869e9ed4de2a7882190061ac76d833766606c9605` |
| runtime | `sha256:102f7a7fdcf0b135ad7944bc62f2c01ec8a536d884fcd3dd6bfb49f3400a722d` | `27d80c665becf3663b691a4e436b7cc3fd9d81526a17bcb4bc101ac3fdb13e04` |
| worker | `sha256:afa28640dbf97f4e3a1933555b26b5011b51ed1c10ad0b14ec85f4e6b515ce74` | `8528437a114790c43e5085a0c2dfcd609eac62531225d4af4fdb7415867bf01e` |

A build-local seal protects the internal manifest. Verify the outer digest
independently before use. This build has no publisher endorsement. Preserve
each `TICKET-NNN.receipt` beside the private archive. Each is the unedited
post-archive worktree receipt for that ticket. It is valid only at that
worktree. The next pipeline changes the hash. Use `bash bin/pipeline.sh receipt`
for the current checkout. Gate receipts carry no authority to distribute.

## Evidence by ticket

Each range begins at REQ-001 within its linked ticket. The links identify
the full requirements and their verification conditions. Run the named
public suites from [the test directory](../../integrations/project/tests).
The table distinguishes the supported local behavior from outstanding
claims. The pilot retains its own decision.

| Step | Ticket | Through | Public suites | Scope of evidence |
|---|---|---|---|---|
| B01 | [TICKET-094](tickets/closed/TICKET-094-blue-footprint.md) | REQ-008 | footprint | Approval, project scope, multiple releases, restored and original inventory. |
| B02 | [TICKET-095](tickets/closed/TICKET-095-blue-capabilities.md) | REQ-004 | capabilities | Session grants, published tools, unavailable service, invalidation. |
| B03 | [TICKET-096](tickets/closed/TICKET-096-blue-worker.md) | REQ-004 | worker | Four inventory profiles, worker package records, interruption and cleanup. |
| B04 | [TICKET-097](tickets/closed/TICKET-097-blue-ledger.md) | REQ-004 | ledger | Finite attempts, dependency order, replay, concurrency and expiration. |
| B04A | [TICKET-098](tickets/closed/TICKET-098-blue-enforcement.md) | REQ-012 | managed, managed_hosts, blue_hosts | Parent and child limits, stop and resume, missing proof, role confinement and redacted audit. See client limits below. |
| B05 | [TICKET-099](tickets/closed/TICKET-099-blue-manager.md) | REQ-005 | manager | Native Codex calls, declined reviewer and operator handoff. No live Blue turn. |
| B06 | [TICKET-100](tickets/closed/TICKET-100-blue-build.md) | REQ-004 | build | Package field counts, local membership and supplied build statement. No reproducibility claim. |
| B07 | [TICKET-101](tickets/closed/TICKET-101-blue-sbom.md) | REQ-004 | sbom | Bounded Cargo, CycloneDX and selected SPDX profiles. Syft and full SPDX qualification held. |
| B08 | [TICKET-102](tickets/closed/TICKET-102-blue-provenance.md) | REQ-004 | provenance | Supplied release records and declared license fields. No tool or issuer qualification inferred. |
| B09 | [TICKET-103](tickets/closed/TICKET-103-blue-reports.md) | REQ-004 | reports | Saved static and runtime metadata. No live collection or independent assessment. |
| B10 | [TICKET-104](tickets/closed/TICKET-104-blue-configuration.md) | REQ-004 | configuration | Approved deployment metadata, class, freshness and scope. |
| B11 | [TICKET-105](tickets/closed/TICKET-105-blue-certificates.md) | REQ-003 | certificates | Saved public certificate dates only. No live connection or issuer trust claim. |
| B12 | [TICKET-106](tickets/closed/TICKET-106-blue-controls.md) | REQ-004 | controls | Fixture issuers, exclusions, verified passes, missing or failed cases and withdrawal. |
| B13 | [TICKET-107](tickets/closed/TICKET-107-blue-panel.md) | REQ-005 | panel | Real seats, scripted readings, explicit disagreements, missing replies and independent closure. |
| B14 | [TICKET-108](tickets/closed/TICKET-108-blue-recheck.md) | REQ-004 | recheck | Partial correction, independent retest, expiry and targeted reopening. |
| B15 | [TICKET-109](tickets/closed/TICKET-109-blue-status.md) | REQ-004 | status | Private CLI, tmux, offline browser, scoped approval, revocation and expiry. |
| B16 | [TICKET-110](tickets/closed/TICKET-110-blue-kit.md) | REQ-005 | kit, distribution, footprint | Cold worker load, upgrade from 1.2, interrupted recovery, custom files and inventory import. |
| B17 | [TICKET-111](tickets/closed/TICKET-111-blue-acceptance.md) | REQ-005 | blue_acceptance, blue_hosts | One project through correction and reopening. Native ARM64 only. |
| B18 | [TICKET-112](tickets/closed/TICKET-112-blue-pilot.md) | REQ-004 | Operator CLI, [pilot integration cases](../../tests/cli/controls/pilot.rs) | Readiness exercised on fictional records. [Private review pending](../guide/pilot-readiness.md) under REQ-001. |

This index covers 91 ticket requirements. An indexed requirement can
include an explicit hold. The following nine program scenarios span tickets.

| Program case | Rehearsal and observation |
|---|---|
| REQ-001 | Capabilities and managed discovery distinguish a pinned operation from one usable by this session. |
| REQ-002 | Saved summaries retain producer and scope, reject malformed data and distinguish empty from verified. |
| REQ-003 | Panel and source grouping retain separate opinions while grouping repeated evidence. |
| REQ-004 | Reviewer and panel events distinguish timeout, denial and refusal. No automatic request to another provider. |
| REQ-005 | Build and repair histories keep earlier claims. Changed input, reused evidence and stale parents cannot establish the current decision. |
| REQ-006 | The final inventory attempt leaves three named questions. Restart and replay add no completed check. |
| REQ-007 | Two roles use the same project after restart. The child cannot read another seat's receipt. |
| REQ-008 | Deployment changes invalidate deployment evidence while preserving the same build. A missing build identity remains unknown. |
| REQ-009 | QA metadata cannot answer a production question for the same build. |

## Fictional application

The fixture creates a private application from the installed launcher. Its
initial release runs in QA and then in production with the same build. A
later release changes the revision, build and approved control policy.
All issuer keys and worker inputs are fictional or public fixture data.
The driver removes only its temporary projects and associated storage.

| Point in the review | Expected decision |
|---|---|
| First opening | Four questions, no observed facts. Pause and restart preserve the stop. |
| Two children compete | One authorized check counts two packages. Exact retry reuses the same request. The other child has no proof. |
| Reviewer declines | The manager can end with gaps. Tenant, session and audit evidence remain due. |
| QA to production | Keep the build statement and static summary. Recheck deployment-specific settings and runtime evidence. |
| Formal record | Sign-out remains a reported failure. Missing, denied and interrupted readings cannot authorize closure. |
| Supplied change | A self-review verifies zero parts. Independent records then verify one and two parts. A separate closer attests. |
| New contradiction | Retain the original closing citation. Reopen the server part only and keep the client result. |

The sign-out failure and the later panel use separate records. The
panel changes the policy, issuer and revision and uses a new fictional
input. The panel checks malformed opinions, disconnection during an
examination, explicit gaps and independent progress. Its readings are
scripted. The repair history also has its own case and source revision.
It makes no claim to have repaired the earlier sign-out failure.

The last line from `blue_acceptance.py` is a JSON receipt for the
fictional run. Keep it private beside the candidate. The normalized
decisions above are comparable across runs. Request identities, issuer
keys and resulting citations can vary. Preserve the original receipt
to compare a replay within one installation.

## Reproduction

For this historical 1.3.16 rehearsal use the test sources and worker pin
from revision `9a01da544a1a0377812d29406388454dd69f9339`. Later suites
expect the renamed 1.3.17 image commands.

Use an extracted archive with its separately verified SHA-256, a local
Unix Docker socket and the test prerequisites in the
[project guide](../../integrations/project/README.md#maintainers).
Use an existing trusted 1.2 launcher for the two upgrade scenarios.
The test driver uses the local debug CLI for independent fixture checks,
Node for temporary fictional signatures, and separate native host tools.
The installed offline CLI itself needs none of those test tools.
Set `kit` to the extracted kit directory and `original` to the resolved
1.2.0 executable. Export `OMP_BIN`, `SCORCHKIT_BROWSER` and
`SCORCHKIT_CHROMEDRIVER` as absolute paths to native OMP, Chrome and
a matching ChromeDriver. Keep the built debug CLI in the same Cargo
target directory across checks.

```sh
set -eu
just check
cargo build --locked --bin scorchkit
test -x "${CARGO_TARGET_DIR:-target}/debug/scorchkit"
suite=integrations/project/tests
payload="$kit/linux-arm64"
python3 -Bu "$suite/distribution.py" "$kit" --full
for name in footprint kit
do
    python3 -Bu "$suite/$name.py" "$payload" "$original" || exit 1
done
for name in capabilities worker ledger managed managed_hosts manager build sbom provenance reports configuration certificates controls panel recheck status blue_hosts blue_acceptance
do
    python3 -Bu "$suite/$name.py" "$payload" || exit 1
done
```

Run the [standalone checks](../../integrations/defense/README.md) separately.
Use `just validate` before completion and again after archiving the ticket,
then verify the current receipt. A failed fixture or missing dependency
must be recorded. A passing repository gate does not run the entire matrix.

## Separate operator handoff

The B18 reader runs from the operator source tree. It does not change the
archive identified above. The [handoff](../guide/pilot-readiness.md)
covers retention, recipients, a genuine change and the evidence required
to lift each hold. The pending report consumed no evidence. Its checksum
identifies the handoff only. A separate rehearsal with synthetic
signatures reproduced three established controls, a reported SESSION
failure and unknown case history. There was no approved product packet.

```sh
cargo test --locked --test cli pilot
cargo build --locked --bin scorchkit
"${CARGO_TARGET_DIR:-target}/debug/scorchkit" review-pilot
```

## Platform and client evidence

| Boundary | Local evidence | What remains held |
|---|---|---|
| ARM64 | Native Linux Docker 29.10.1 and Compose 5.8.1. Four offline images. An isolated 1.2 project retained observations and custom content through upgrade, rollback and return. | Use the same original volume and private identity. An inventory import cannot restore assignments. |
| AMD64 | No qualified worker or native run for this candidate. | Supply the pinned worker, inventory and native machine. Repeat the installer, suite and recovery checks and compare normalized decisions. |
| CLI and direct MCP | Same approved inputs and assignment limits with no lifecycle hooks. One protected inventory citation, three remaining questions and a refusal to close. | A host with arbitrary local access still needs OS isolation. |
| Codex 0.179.0 | Native app server with a private profile. Manager and child tools, early closure and missing proof denials, accepted worker reply and restart through direct stdio. | No provider turn, live Daybreak Blue, automatic model selection or trusted hook. |
| Claude Code 2.1.355 | Native manager and child connections. The explicit stdio rehearsal used each scope. | Native tool decisions and live conversations remain unqualified. Obtain a separately authorized session and matching tool receipts. |
| OMP 19.8.4 | Real manager and child MCP calls in cold profiles, including two early denials, the inventory receipt and its submission. The interactive prompts used a scripted loopback responder. | A synthetic responder establishes no live reviewer identity. Do not reuse a cached catalog across connections. |
| Product and distribution | No real product data, installation changes or publication. | Obtain separate private scope, owner confirmation, backup, rollback point and explicit release authority. |

For the OMP fixture, start a fresh profile for each seat. Install the
generated MCP configuration there. Keep `mcp.shared` false, use the
seven-second discovery setting, set `tools.commands` false and
`tools.approvalMode` to `always-ask`. Limit the session to
`--only-mcp=scorchkit_review`. A separate `render-system` probe in
the same profile populated a cache. The next client then called a tool
before listing it on that connection, and the service refused it. Run
standalone discovery in a different disposable profile. This setup
does not change system settings or the project service's permission checks.
