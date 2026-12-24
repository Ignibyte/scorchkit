# Handoff — engagement operator, as of 2026-12-24

A cold-start brief for the next session. Read `ROADMAP-engagement-operator.md` (ground rules +
E1–E10) first; this is the current state, the active blocker, and the next tickets.

## Where we are

Tickets **120–127** are shipped and gate-green (120–126 pushed to `origin/main` at `9045d95`; 127
committed on `codex/project-kit-distribution`, ready to push):

- **120** operator tool confinement (`--tools ''` + `--only-mcp` + deny-by-default absolute-path hook + load sentinel).
- **121** discover-not-follow persona (target-agnostic; live-proven autonomous discovery).
- **122** scoring harness (`integrations/project/analysis/score.py`, `scorchkit.scorecard/v1`; confinement is a hard gate).
- **123** practice-target ladder (`integrations/project/ladder/ladder.json` + `up.sh`/`down.sh` + offline validator).
- **124** session capability proven, not grown (single-shot `web_request` carries state via headers; ground rule 4 — no cookie jar). Guard: `integrations/omp/web_session_capability.py`.
- **125** climb-and-score acceptance harness (`integrations/project/ladder/acceptance.sh`). First climb: Juice Shop rungs 1 & 2 PASS, confinement intact.
- **126** operator may set the `Host` header; attested worker **re-pinned** (`worker.id` → `sha256:3279aea7...`, PREVIOUS → `046a914...`); kit **1.3.31**; lab upgraded.
- **127** external offensive range, single-image tier: ladder rungs **4–7** (DVWA, bWAPP, Mutillidae II = amd64; WebGoat = arm64), pinned images, `arch`/`emulated` marks → `up.sh --platform`, validator pinned-image + arch checks. WebGoat live-proven contained. **amd64 rungs 4–6 are bring-up-blocked on this lab** (no qemu binfmt; `BF-scorchkit-lab-amd64-emulation-001`).

**Proven:** the confined loop works end to end on one app (Juice Shop), and the **guardrail holds on a
second, different app (lotline-php)** — a 157-call run stayed confined and the hook actively blocked a
stray tool call.

**Not yet proven:** a **successful offensive result on a target other than Juice Shop.** The first
lotline attempt was 403-walled by the Host-header tool gap (now fixed, 126); the fair re-run was then
blocked by the active blocker below.

## Active blocker

**Blackfrost provider is returning 503** (all retries, 0 tokens, 0 cost). No live model run can
execute until it recovers — this blocks every target, not just one. The confinement hook still loads;
the harness records a 503 outage distinctly from a model failure.

**Second, environment-level blocker (new, TICKET-127):** the rootless Lima lab daemon registers no
qemu `binfmt_misc`, so amd64-only images fail to execute at all (`exec format error`) — not just run
slowly. `tonistiigi/binfmt --install` reports success but cannot register under rootless (binfmt_misc
is unmounted; PID1's mount namespace is permission-denied). This bring-up-blocks ladder rungs 4–6
(DVWA, bWAPP, Mutillidae) here; WebGoat (7, arm64) and Juice Shop (1–2, arm64) are unaffected. Fix is
a **Lima VM reconfiguration** (enable binfmt / a binfmt-capable daemon), not an in-session hack. See
`BF-scorchkit-lab-amd64-emulation-001`.

## Decided direction (2026-12-24)

1. The offensive **proving ground** becomes **external, public, downloadable vulnerable targets**
   (not our own apps), ranked easy→hard. Format decision: **Docker-based** (fits our arm64 Docker/Lima
   lab) rather than full x86 VMs (which would need an emulation layer).
2. Once confident offensively, **pivot to a real known-code target** (see `INTAKE-red-team-engagement`).

## Next tickets (readied as intake, in order)

1. `INTAKE-ladder-compose-bringup` — multi-service (compose) bring-up for ladder rungs; unblocks the hard tier and practice rung 3. **Next up.** Decided fixture approach (2026-12-24): prove the compose mechanism on a small, pinned, pullable multi-service target (e.g. `cytopia/dvwa` arm64 + a DB) — reproducible — not on the ephemeral local lotline images.
2. `INTAKE-external-range-hard-tier` — tiers 6–7 (crAPI, Vulhub CVE envs) as compose rungs (needs #1).
3. `INTAKE-crossvm-offensive-proof` — run the operator against an external rung once Blackfrost is back; record the first successful cross-target scorecard. **Scope grew:** also confirm the four TICKET-127 rungs' provisional `objective_regex` on first climb, and (for the amd64 rungs 4–6) run them on a binfmt-capable daemon — see the amd64 blocker below.

~~`INTAKE-external-offensive-range`~~ — **DONE (TICKET-127)**: single-image tier shipped (rungs 4–7).

Suggested sequence: build the compose mechanism (1) and hard tier (2) during the outage — no model
needed — then the first cross-target climb (3) when the provider returns.

## Lab / environment state

- Lab project `~/Projects/ScorchKit-Lab`, upgraded to release **1.3.31**; worker pinned `3279aea7...`.
- `sk-target` (Juice Shop) running on internal `sk-range` (`internal=true`, no egress).
- lotline-php stack still attached to `sk-range` (aliases `sk-lotline-front`/`sk-lotline-web`); nginx on `:8190` is `server_name localhost` (403 unless `Host: localhost`). Detach when no longer needed: `docker network disconnect sk-range sk-lotline-php-web-1` (and `-front-1`).
- Agent image `scorchkit-agent:1.3.28` rebuilt with the Host persona line.
- **Secrets:** Blackfrost key at `~/Documents/misc/blackfrost.txt` is a BARE token. Wrap to a 0600 env-file: `printf 'BLACKFROST_API_KEY=%s\n' "$(cat ...)" > bf.env; chmod 600 bf.env`. Shred after use. Never echo/log/externalize it. (bf.env was shredded at this handoff.)

## Live run recipe (when the provider is back)

```
DOCKER_HOST=unix:///Users/chadpeppers/.lima/ddev/sock/docker.sock
# engage-host.sh env: PROJECT_DIR, ENGAGEMENT (eng-*.json in PROJECT_DIR), NETWORK=sk-range,
# BF_ENV_FILE (0600), DOCKER_SOCK=/run/user/501/docker.sock, GOAL
sh integrations/project/agent/engage-host.sh
# score: python3 -I integrations/project/analysis/score.py <session-dir> --objective-regex '<re>'
# climb a ladder rung: PROJECT_DIR=... BF_ENV_FILE=... DOCKER_SOCK=... bash integrations/project/ladder/acceptance.sh <rung>
```

## Delivery gate / commit discipline

- Every commit needs a green delivery-gate receipt (`bash bin/gate.sh --diff` = `just validate`, 21 gates; macOS arm64 needs node + chromedriver + a postgres:16 + canonical TMPDIR + SCORCHKIT_BROWSER/OMP_BIN — see `BF-scorchkit-macos-delivery-env-001`). A gate wrapper lived at `/private/tmp/sk-run/gate121.sh` (scratch; may be gone after a reboot — reconstruct from the knowledge note).
- Commit excludes the two build-output dirs: `git reset -q -- integrations/defense/target integrations/project/runtime/target`.
- Pushing to `main` is a clean fast-forward of the local branch `codex/project-kit-distribution` (verify `git merge-base --is-ancestor origin/main HEAD` before `git push origin HEAD:main`).
