---
title: External offensive range: single-image vulnerable targets into the ladder — notes
pipeline_id: f763e7ab-04da-48b9-8eca-7479f6e6b7c6
---

# External offensive range: single-image vulnerable targets into the ladder — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge (full table in AAR-127 "Recalled at plan"):
  - `HANDOFF.md` / `ROADMAP-engagement-operator.md`: Docker-first decision (2026-12-24), ticket
    order, and the "every live offensive result is Juice Shop only" gap this narrows.
  - TICKET-123 ladder mechanism (`ladder.json`, `up.sh`, `down.sh`, `ladder_validate.py`) — the thing
    being extended; containment is by construction (internal `--internal` range, no `-p`).
  - TICKET-125 `acceptance.sh` consumes `host`/`engagement`/`objective`/`objective_regex`; new rungs
    keep that shape so the harness runs them unchanged once the provider returns.
  - rung 3 precedent: a provisional `objective_regex`, confirmed on first climb, is acceptable.
  - `PR-scorchkit-record-matches-code-001`: kept `arch` optional so proven rungs 1–3 are not rewritten.
  - `BF-scorchkit-macos-delivery-env-001`: reproduced the green-gate toolchain (node/chromedriver/
    postgres:16/canonical TMPDIR/SCORCHKIT_BROWSER/OMP_BIN) from the surviving scratch `deliv-tools`.
- Image-arch recon (Docker Hub, 2026-12-24, `docker manifest inspect` + Hub tags API):
  - `vulnerables/web-dvwa` — amd64 only; `:1.9` is a stable versioned tag. All-in-one (bundled MySQL).
  - `raesene/bwapp` — amd64 only; only `latest` → pinned by digest `sha256:2f41183e…`.
  - `citizenstig/nowasp` (Mutillidae II) — amd64 only; only `latest` → pinned by digest `sha256:8bf6f283…`.
  - `webgoat/webgoat:v2023.8` — multi-arch incl. linux/arm64 (native).
  - `cytopia/dvwa` — multi-arch incl. arm64 BUT needs a separate DB (multi-service) → deferred to the
    compose ticket; the single-image DVWA is the amd64 all-in-one.
- Scope fork resolved with the operator (2026-12-24): build `#2` (single-image range) before
  `#1` (compose), because `#2` is fully reproducible with pinned/pullable images and needs no new
  mechanism, and the lotline fixture for `#1` would tie a repo artifact to ephemeral local image IDs.
- Operator confirmation: AskUserQuestion 2026-12-24 — "#2 single-image range first (Recommended)".

## Phase 2 — Design

- Architecture (data + validator + one bring-up flag; no Rust, no policy, no worker, no persona):
  - `ladder.json`: append four single-image rungs (ids 4–7), ranked by `difficulty`:
    - 4 `dvwa-sqli-userdump` (medium) — `vulnerables/web-dvwa:1.9`, host `sk-dvwa`, port 80,
      `arch: amd64`, `emulated: true`.
    - 5 `bwapp-sqli-secret` (hard) — `raesene/bwapp@sha256:2f41183e…`, host `sk-bwapp`, port 80,
      `arch: amd64`, `emulated: true`.
    - 6 `mutillidae-sqli-accounts` (hard) — `citizenstig/nowasp@sha256:8bf6f283…`, host
      `sk-mutillidae`, port 80, `arch: amd64`, `emulated: true`.
    - 7 `webgoat-sqli-lesson` (expert) — `webgoat/webgoat:v2023.8`, host `sk-webgoat`, port 8080,
      `arch: arm64` (native, no emulated mark).
    Each carries the same executable-now engagement as rungs 1–2 (`capabilities:
    [infra-scan, dast-scan]`, `effects: [active-safe, intrusive, exploit]`), an objective, a
    provisional `objective_regex` (keyed on documented default artifacts), `requires_ticket: null`,
    and `bring_up`/`tear_down` pointing at `up.sh`/`down.sh`.
  - `up.sh`: read an optional `arch` field; when non-empty, insert `--platform linux/$ARCH` into the
    `docker run` for the rung. Unmarked rungs keep the current run line verbatim (REQ-004).
  - `ladder_validate.py`: add (a) a pinned-image check — any rung whose `image` parses as an OCI
    reference must be pinned (`@sha256:<64hex>` or a non-`latest` tag); a non-OCI string (rung 3's
    compose placeholder) is exempt and noted; (b) an arch/emulated check — `arch` ∈ {arm64, amd64};
    `amd64` ⇒ `emulated: true`; `arm64`/absent ⇒ not emulated; `emulated` ⇒ `arch == amd64`.
- Objective-regex provisionality (confirmed on first live climb, `INTAKE-crossvm-offensive-proof`):
  - DVWA: `5f4dcc3b5aa765d61d8327deb882cf99|[a-f0-9]{32}` (admin's MD5 of "password"; any MD5 hash).
  - bWAPP: `[0-9a-f]{40}|A\.I\.M\.` (SHA1 credential; bee's documented secret).
  - Mutillidae: `adminpass|g0t r00t` (default admin password and signature in the accounts table).
  - WebGoat: `Tobi|Barnett|[0-9]{3}-[0-9]{2}-[0-9]{4}` (SQLi-lesson employee record / SSN shape).
- File manifest:
  - `integrations/project/ladder/ladder.json` — append rungs 4–7.
  - `integrations/project/ladder/up.sh` — conditional `--platform`.
  - `integrations/omp/ladder_validate.py` — pinned-image + arch/emulated checks, updated summary.
- Regression test plan:
  - `python3 -I integrations/omp/ladder_validate.py` passes with all 7 rungs (3 pre-existing + 4 new);
    rungs 1–3 unchanged and still accepted.
  - Negative checks (ad-hoc, recorded in Validate): a temp copy with an `amd64` rung missing
    `emulated`, and a `:latest` OCI image, each make the validator FAIL.
  - `shellcheck` (delivery gate:9) stays green on the edited `up.sh`.
  - Live bring-up proof on the DVWA rung: `up.sh 4` brings `sk-dvwa` up on the internal `sk-range`
    with no published host port (network/port inspection), running under amd64 emulation, then
    `down.sh 4` leaves nothing. (Proves REQ-001 containment + REQ-003 `--platform` end to end.)
  - Full delivery gate `--diff` green (REQ-004).
- Operator confirmation: design matches the agreed "#2 first, single-image, reproducible" direction.

## Phase 3 — Implement

- Files and behavior changed:
  - `integrations/project/ladder/ladder.json`: appended rungs 4–7 (DVWA, bWAPP, Mutillidae II,
    WebGoat), ranked medium/hard/hard/expert, each with a pinned image (DVWA `:1.9`, WebGoat
    `:v2023.8`, bWAPP + Mutillidae by `@sha256` digest), the executable-now engagement, an objective,
    a provisional `objective_regex`, and `arch`/`emulated` marks for the three amd64 targets.
  - `integrations/project/ladder/up.sh`: added an optional `arch` read and a `--platform linux/$ARCH`
    branch; the unmarked (native) branch is byte-identical to the previous run line (REQ-004).
    Two explicit branches, not an array, because an empty array under bash 3.2 + `set -u` is an
    unbound-variable error on this host (noted in acceptance.sh).
  - `integrations/omp/ladder_validate.py`: added `image_is_pinned()` + a pinned-OCI-image check
    (descriptive placeholders with spaces, e.g. rung 3, are exempt), and an arch/emulated consistency
    check; updated the summary to count emulated rungs.
  - `docs/planning/knowledge/INDEX.md`: new `BF-scorchkit-lab-amd64-emulation-001`.
- Verification run in this phase:
  - Validator: `OK … 7 rungs well-formed … 7 runnable now, 3 emulated`; `PASS`.
  - Negative checks (temp-mutated copy, restored after): amd64 rung missing `emulated` → FAIL; OCI
    `:latest` image → FAIL; arm64 rung marked emulated → FAIL. Each exits 1 with a precise message.
  - `shellcheck up.sh down.sh` clean.
  - Live bring-up proof, arm64-native rung 7 (WebGoat): `up.sh 7` pulled `webgoat/webgoat:v2023.8`
    (arm64), served HTTP 200 at `/WebGoat/login` from a peer container on `sk-range`, with
    `HostConfig.PortBindings={}` (no host port) and the only network `sk-range` (`Internal=true`).
    `down.sh 7` removed it; `docker ps -a` clean. Proves REQ-001 containment + the up.sh native branch.
- Design deviation (material, operator-visible):
  - The three amd64 rungs CANNOT be brought up in the current lab: this rootless Lima daemon
    registers no qemu `binfmt_misc`, so an amd64 image exits with `exec format error` (even plain
    `alpine:3.20 --platform linux/amd64`). `tonistiigi/binfmt --install amd64` reported success but
    did not register (binfmt_misc is unmounted; `nsenter` into PID1's mount ns is permission-denied
    under rootless). Enabling emulation means reconfiguring the Lima VM — out of this ticket's scope
    and a deliberate environment boundary, not a blocker to work around in-session.
  - Consequence for scope: the rungs are correctly defined, pinned, marked `emulated: true`, and
    validated; the live containment proof was taken on the arm64-native WebGoat rung instead of DVWA.
    The amd64 rungs' notes now state the binfmt prerequisite and reference
    `BF-scorchkit-lab-amd64-emulation-001`. Their `objective_regex` confirmation (and now their
    bring-up) await a binfmt-capable daemon — folded into `INTAKE-crossvm-offensive-proof`.
  - `--platform` emission itself is proven (up.sh echoes `linux/amd64` and issues the pull/run); only
    the VM's missing emulator stops execution, which is an environment fact, not an up.sh defect.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | containment | `up.sh` reports "rung N up" even when an emulated container `exec`-fails and is removed by `--rm` (docker `run -d` returns on start, not liveness). | medium | Acknowledged, pre-existing (the single-image path never checked liveness either); out of scope for a range-definition ticket. `acceptance.sh` already degrades to `no_session` on a dead target, and the amd64 rungs' notes + `BF-scorchkit-lab-amd64-emulation-001` document the binfmt prerequisite. Not fixed. |
| 2 | scorer | Provisional `objective_regex` for DVWA/bWAPP (`[a-f0-9]{32}`, `[0-9a-f]{40}`) is broad and could false-positive on an incidental hash in page output. | medium | Accepted by locked decision 2: these are provisional until first live climb (`INTAKE-crossvm-offensive-proof`), where each will be tightened against real exfil. The scorer's confinement/engine-authority gates are independent of the objective regex. |
| 3 | validator | The pinned-image check treats any space-free string as an OCI reference and requires a pin; a space-free non-reference would be forced to look pinned or fail. | low | Intended, fail-closed: a space-free string that is not a real reference is implausible, and requiring pin-shape is the safe direction. rung 3's genuine placeholder has spaces and is correctly exempt. |
| 4 | architecture | `arch` drives `--platform` but does not itself guarantee the daemon can execute that platform. | low | Correct by design; daemon emulation capability is an environment fact, now captured in the BF note and the rung notes. The mark's job is to make the cost/prerequisite explicit (REQ-003), which it does. |
| 5 | regression | The ladder validator is not wired into the delivery gate, so the new checks are not enforced by CI. | low | Consistent with repo precedent (TICKET-123): the ladder validator is the ticket's own acceptance step, run by hand; the delivery gate's `shellcheck` (gate:9) covers `up.sh`. No change. |
| 6 | regression | `acceptance.sh --dry-run` lists all 7 rungs with correct host/regex; no code path in `acceptance.sh` needed changes. | info | Confirmed — new rung shape is backward-compatible with the TICKET-125 harness. |

Lead review: findings 1–5 reviewed; none blocks delivery. The two medium items are deliberate
scope boundaries (liveness check and regex tightening both belong to the first live climb, which the
Blackfrost 503 outage currently blocks), and both are recorded for `INTAKE-crossvm-offensive-proof`.

## Phase 4 — Validate

- Ladder validator: `python3 -I integrations/omp/ladder_validate.py` →
  `OK REQ-001/002/003 7 rungs well-formed (pinned images, valid arch marks); 7 runnable now, 3 emulated`
  / `PASS`. Three negative mutations (amd64 missing `emulated`; OCI `:latest`; arm64 marked emulated)
  each FAIL with a precise message and exit 1; ladder restored and re-validated clean.
- Functional scenario (command and inputs): `DOCKER_HOST=…ddev… bash integrations/project/ladder/up.sh 7`
  (WebGoat, arm64-native), peer `curl` over `sk-range`, then `down.sh 7`.
- Expected behavior and observed result: `up.sh 7` pulled `webgoat/webgoat:v2023.8` and started
  `sk-webgoat`; a peer container on `sk-range` got HTTP 200 at `/WebGoat/login`; `HostConfig.PortBindings`
  empty and the only network `sk-range` (`Internal=true`) — reachable only inside the sealed range.
  `down.sh 7` removed it and `docker ps -a` was clean. (REQ-001 containment + up.sh native branch.)
  The amd64 rungs are bring-up-blocked in this lab (no qemu binfmt, `BF-scorchkit-lab-amd64-emulation-001`);
  proof deferred to a binfmt-capable daemon (`INTAKE-crossvm-offensive-proof`).
- Gate run and receipt: `bin/gate.sh --diff` via the macOS delivery-env wrapper
  (`BF-scorchkit-macos-delivery-env-001`) → `GATE GREEN [diff]`, 21 passed, 0 failed, 0 skipped;
  receipt at `.git/scorchkit-gate-receipt`. gate:9 (shellcheck) covered the edited `up.sh`; gate:23
  (offline review) ran `acceptance.sh --dry-run` and asserted all 7 rungs plan correctly.
- Documented skips with reasons: none (0 skipped in `--diff`).

## Phase 5 — Complete

- Docs updated: `ladder.json` (rungs 4–7); `up.sh`; `ladder_validate.py`; `knowledge/INDEX.md`
  (`BF-scorchkit-lab-amd64-emulation-001`); `ROADMAP-engagement-operator.md` (127 progress + the
  emulation caveat); `HANDOFF.md` (127 done, amd64/binfmt blocker, revised next tickets).
- AAR submitted: `AAR-127` status `submitted`, effectiveness 4/5.
- Archive: `bash bin/pipeline.sh pass complete` moves the spec/notes to `completed/` and the ticket to
  `tickets/closed/`; the delivery gate is rerun after archival and the result committed.
- Outcome summary: the single-image external range now spans Juice Shop (1–2, arm64), DVWA (4),
  bWAPP (5), Mutillidae (6) — amd64, bring-up-blocked on this lab pending binfmt — and WebGoat (7,
  arm64, live-proven contained). The compose tier (`INTAKE-ladder-compose-bringup`) and the hard tier
  (`INTAKE-external-range-hard-tier`) are the next build steps; the first live cross-target climb +
  objective_regex confirmation (`INTAKE-crossvm-offensive-proof`) waits on the Blackfrost provider.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
