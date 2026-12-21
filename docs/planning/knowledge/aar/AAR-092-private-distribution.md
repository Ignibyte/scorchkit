---
aar: AAR-092-private-distribution
ticket: TICKET-092
pipeline: private-distribution
status: submitted
opened: 2026-12-21
submitted: 2026-12-21
effectiveness: 4
---

# AAR-092 — Bootstrap inventory projects through a separate signed distribution

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-platform-001 | AAR-091 | Preserve the original architecture of a database. |
| PR-scorchkit-kit-recovery-001 | AAR-091 | Check corruption of installed and downloaded data. |
| PR-scorchkit-release-source-identity-001 | AAR-085 | Pin the distributor and the source independently. |
| PR-scorchkit-project-context-001 | AAR-089 | Exercise native OMP in an actual generated folder. |

## What happened

The operator requested a single command and release channels independent
of core. Kept core public and published the signed project kit in a separate
repository. Read back all 17 downloads before locking v1.2.0. The image
workflow verified three indexes and six platform digests. The initial
clean Ubuntu install retrieved the signed downloads and started OMP
without a GitHub account, core checkout, host Rust or prior images.

## Novel findings

The user chose npx with a GitHub package. npm 12 required an explicit Git
option. A repository, its packages and its release downloads have separate
visibility controls. Anonymous downloads kept setup usable before changing
any package permissions. Check both paths with an empty Docker profile.

The operator approved temporarily enabling public package creation.
Only the three project images became public. A browser interruption
extended the window. Verified the original private-only creation policy
after saving and reloading. Keep policy edits short and independently
check their saved state after any interruption.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-channel-history-001 | Rollback could choose an unused staged version. | Inspection of project dispatch. |
| BF-scorchkit-cold-start-001 | Initial load progress preceded JSON. GitHub access also depended on npm version and package visibility. | Cold CLI trial, npm 12 launch and anonymous pulls. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-channel-history-001 | Save the exact predecessor per project and destination. Skip a release during testing. | Global release ordering cannot recover project history. |
| PR-scorchkit-cold-start-001 | Start with empty stores, use the public command, parse actual JSON and test anonymous delivery paths independently. | Warm caches and authenticated publishing can hide first-run failures. |

## Effectiveness

Both platform trials exercised a skipped version, an unrelated damaged
kit, opt-in adoption and retained project data. The Mac used emulation
for AMD64. Synthetic OMP conversations tested project discovery and
delegation without changing provider settings or spending model credits.
After restoring the policy, a second clean Ubuntu host pulled directly
from the public registry. All six Docker image identities matched their
signed platforms and the first report triggered the compiler download.
