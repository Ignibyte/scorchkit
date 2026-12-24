---
aar: AAR-127-external-offensive-range
ticket: TICKET-127
pipeline: external-offensive-range
status: submitted
opened: 2026-12-24
submitted: 2026-12-24
effectiveness: 4
---

# AAR-127 — External offensive range: single-image vulnerable targets into the ladder

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| `HANDOFF.md` + `ROADMAP-engagement-operator.md` | Named the 2026-12-24 Docker-first decision, the ticket order, and the honest "one app only" gap this ticket narrows. | Yes — set scope and sequence. |
| TICKET-123 (`ladder_validate.py`, `up.sh`, `down.sh`) | The ladder schema, containment-by-construction bring-up, and the offline validator this ticket extends. | Yes — the mechanism being added to. |
| TICKET-125 (`acceptance.sh`) | Consumes a rung's `host`/`engagement`/`objective_regex`; new rungs must keep that shape so the harness runs them unchanged. | Yes — constrained the rung fields. |
| rung 3 (lotline) precedent | A rung may carry a provisional `objective_regex` confirmed on first climb. | Yes — justified provisional objectives during the outage. |
| `PR-scorchkit-record-matches-code-001` | Keep the phase docs matched to the shipped code; reconcile before inspect/validate. | Yes — kept `arch` optional to avoid rewriting proven rungs. |
| `BF-scorchkit-macos-delivery-env-001` | The macOS delivery-gate env (canonical TMPDIR, SCORCHKIT_BROWSER, OMP_BIN, pg on PATH). | Yes — reproduced the green-gate toolchain from the surviving scratch tools. |

## What happened

- Added the single-image tier of the external offensive range: four pinned public vulnerable targets
  (DVWA, bWAPP, Mutillidae II, WebGoat) as ladder rungs 4–7, ranked medium→expert, each with the
  executable-now engagement, an objective, and a provisional `objective_regex`.
- Verified every image's arch/tag on Docker Hub first: `vulnerables/web-dvwa`, `raesene/bwapp`,
  `citizenstig/nowasp` are amd64-only; `webgoat/webgoat:v2023.8` and `bkimminich/juice-shop` are
  arm64-native; `cytopia/dvwa` has arm64 but needs a separate DB (→ deferred to the compose ticket).
- Taught bring-up an optional `arch` mark driving `--platform linux/<arch>`, and the offline validator
  a pinned-OCI-image check plus an arch/emulated consistency check (3 negative cases proven to FAIL).
- Live containment proof on the arm64-native WebGoat rung: served HTTP 200 only from inside the
  internal `sk-range` (`Internal=true`), no host port bindings; clean teardown.

## Novel findings

- The rootless Lima lab has no qemu `binfmt_misc`, so amd64 images cannot execute at all
  (`exec format error`), not merely run slowly. `tonistiigi/binfmt --install` reports success but
  cannot register under rootless (binfmt_misc unmounted; PID1 mount ns unreachable). This turns the
  `emulated` mark from a cost signal into a hard bring-up prerequisite in this lab.
- `docker run -d` returns on container *start*, so `up.sh` reports "up" even when an emulated target
  immediately dies; `acceptance.sh` masks this by degrading to `no_session`. Pre-existing, left as-is.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| `BF-scorchkit-lab-amd64-emulation-001` | Rootless Lima daemon registers no qemu binfmt; amd64 ladder rungs are bring-up-blocked (`exec format error`) despite a successful-looking installer. | Live bring-up of the DVWA (amd64) rung during implement. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| — | (none new; `BF-scorchkit-lab-amd64-emulation-001` records the environment fact) | The fix is a Lima VM reconfiguration, not a code rule. |

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

4/5. Recalled knowledge did the heavy lifting on setup: the handoff fixed the scope and sequence, the
TICKET-123 ladder and TICKET-125 harness defined the shape the new rungs had to fit, the rung-3
precedent justified provisional objectives during the outage, and `BF-scorchkit-macos-delivery-env-001`
let me rebuild a green-gate toolchain from surviving scratch tools without rediscovery. The one result
recall could not have prevented — the rootless lab has no amd64 emulation at all — was genuinely novel
and is now captured as `BF-scorchkit-lab-amd64-emulation-001`, so the next session is not surprised by
it. Short of a 5 only because that gap means three of the four new rungs cannot yet be brought up here.
