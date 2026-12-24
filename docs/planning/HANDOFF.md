# Handoff — engagement operator, as of 2026-12-24

A cold-start brief for the next session. Read `ROADMAP-engagement-operator.md` (ground rules +
E1–E10) first; this is the current state, the active blocker, and the next tickets.

## Where we are

Tickets **120–126** are shipped, gate-green, and pushed to `origin/main` (head `9045d95`):

- **120** operator tool confinement (`--tools ''` + `--only-mcp` + deny-by-default absolute-path hook + load sentinel).
- **121** discover-not-follow persona (target-agnostic; live-proven autonomous discovery).
- **122** scoring harness (`integrations/project/analysis/score.py`, `scorchkit.scorecard/v1`; confinement is a hard gate).
- **123** practice-target ladder (`integrations/project/ladder/ladder.json` + `up.sh`/`down.sh` + offline validator).
- **124** session capability proven, not grown (single-shot `web_request` carries state via headers; ground rule 4 — no cookie jar). Guard: `integrations/omp/web_session_capability.py`.
- **125** climb-and-score acceptance harness (`integrations/project/ladder/acceptance.sh`). First climb: Juice Shop rungs 1 & 2 PASS, confinement intact.
- **126** operator may set the `Host` header; attested worker **re-pinned** (`worker.id` → `sha256:3279aea7...`, PREVIOUS → `046a914...`); kit **1.3.31**; lab upgraded.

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

## Decided direction (2026-12-24)

1. The offensive **proving ground** becomes **external, public, downloadable vulnerable targets**
   (not our own apps), ranked easy→hard. Format decision: **Docker-based** (fits our arm64 Docker/Lima
   lab) rather than full x86 VMs (which would need an emulation layer).
2. Once confident offensively, **pivot to a real known-code target** (see `INTAKE-red-team-engagement`).

## Next tickets (readied as intake, in order)

1. `INTAKE-ladder-compose-bringup` — multi-service (compose) bring-up for ladder rungs; unblocks the hard tier and practice rung 3.
2. `INTAKE-external-offensive-range` — tiers 1–5 single-image targets (Juice Shop, DVWA, bWAPP, Mutillidae, WebGoat) into the ladder, ranked, with objectives. Verify each image's arm64/tag before pulling; mark amd64-emulated rungs.
3. `INTAKE-external-range-hard-tier` — tiers 6–7 (crAPI, Vulhub CVE envs) as compose rungs (needs #1).
4. `INTAKE-crossvm-offensive-proof` — run the operator against an external rung once Blackfrost is back; record the first successful cross-target scorecard (fix already deployed).

Suggested sequence: build the range (1, 2) during the outage — no model needed — then climb (4) when
the provider returns, then the hard tier (3).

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
