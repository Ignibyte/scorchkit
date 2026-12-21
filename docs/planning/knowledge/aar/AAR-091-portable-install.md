---
aar: AAR-091-portable-install
ticket: TICKET-091
pipeline: portable-install
status: submitted
opened: 2026-12-21
submitted: 2026-12-21
effectiveness: 4
---

# AAR-091 — Distribute one prebuilt project kit for ARM64 and AMD64

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-native-signin-001 | AAR-090 | Verify actual terminal answers, not just provider catalogs. |
| PR-scorchkit-project-state-001 | AAR-089 | Preserve storage identity across upgrades. |
| PR-scorchkit-project-context-001 | AAR-089 | Test real role payloads in OMP. |

## What happened

Kit 1.2.0 ships one archive with two Linux architectures. A local
installer selects the Docker server platform and preserves a managed
prior command until activation. Each project uses a prebuilt service
and PostgreSQL. The separate compiler builds project reports offline.

On a clean Linux ARM64 VM, the archived instructions worked without
host mounts, a checkout, Rust or preloaded images. Docker recorded three
local loads and no pulls. The shipped sample produced two entries and
a citation. Native OMP 19.8.4 displayed empty and populated projects
and delegated to two roles through a local scripted provider.

The full installer and project scenarios passed on ARM64 and on AMD64
under Rosetta. Both used two scripted providers and all six roles.
Authentic 1.0 and 1.1 releases each survived upgrade, rollback and
another upgrade. The inventory, project identity and handoff matched.
After a full project copy and a separately verified history snapshot,
the operator's Mac switched to 1.2. Both records and project-owned
files were preserved. The operator's custom report passed its fixture.

On the Mac, Apple's on-device model correctly answered a fresh question
about a fictional checkpoint after a full tmux restart and
`omp --continue`. Both replies identified the same session and provider.
The on-device check passed on both the preceding and final kits.
In the original 1.1 trial, the operator timed the Keychain approval
from Terminal. Blackfrost DeepSeek then returned the correct project
and checkpoint in a new reply after resuming the Apple conversation.

## Novel findings

A client platform and a Docker server platform can differ. The local
builder's advertised list also missed functioning AMD64 emulation.
Exercise a real build, load and run, and report the execution environment.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-platform-001 | Repeating an install without the original override could select a different architecture at activation. | Review of release staging and earlier ARM64-only database locks. |
| BF-scorchkit-kit-recovery-001 | Extracting a new archive left the damaged versioned installation in place. | Installed-file corruption rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-platform-001 | Select the server platform once, require an explicit switch and preserve each project lock's architecture. Test real older kits. | Activation must not silently move an existing database to another architecture. |
| PR-scorchkit-kit-recovery-001 | Exercise a clean installation and a repeat installation with damaged local files. Preserve conflicting files and document recovery. | A clean archive does not repair an already installed release. |

## Effectiveness

4 of 5. Both payloads and authentic rollback paths ran successfully,
including a clean Linux installation. AMD64 ran through emulation.
Native AMD64 hardware remains unverified.
