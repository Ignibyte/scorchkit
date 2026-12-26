#!/usr/bin/env bash
# TICKET-123 - bring up a ladder rung's target on the internal (no-egress) range.
# Usage: ladder/up.sh <rung-id>
# Reads ladder.json for the rung's image/host/ports. Refuses rungs gated on a future ticket.
# Contained by construction: the range is created with --internal and the container publishes no host port.
set -euo pipefail

RUNG="${1:?usage: up.sh <rung-id>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
LADDER="$HERE/ladder.json"

read_rung() {
  python3 -I - "$LADDER" "$RUNG" "$1" <<'PY'
import json, sys
ladder, rung_id, field = sys.argv[1], int(sys.argv[2]), sys.argv[3]
doc = json.load(open(ladder, encoding="utf-8"))
if field == "network":
    print(doc["network"]); sys.exit(0)
for r in doc["rungs"]:
    if r["id"] == rung_id:
        v = r.get(field)
        print("" if v is None else v); sys.exit(0)
sys.exit("no rung %d" % rung_id)
PY
}

NETWORK="$(read_rung network)"
IMAGE="$(read_rung image)"
HOST="$(read_rung host)"
GATED="$(read_rung requires_ticket)"
ARCH="$(read_rung arch)"

if [ -n "$GATED" ]; then
  echo "rung $RUNG is gated on TICKET-$GATED (needs tools that do not exist yet); refusing to bring up" >&2
  exit 3
fi

# Ensure the internal (no-egress) range exists. --internal gives the containers no gateway.
if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  docker network create --internal "$NETWORK" >/dev/null
  echo "created internal network $NETWORK"
fi

if docker inspect "$HOST" >/dev/null 2>&1; then
  echo "rung $RUNG target $HOST already up"
  exit 0
fi

# Optional per-rung environment (KEY=VALUE), e.g. a server that must be told to bind 0.0.0.0 rather
# than loopback so it is reachable inside the range. These set -e variables only; they never publish a
# port or grant egress. (bash 3.2 + set -u: build the array element by element and expand it guarded.)
ENV_ARGS=()
while IFS= read -r _kv; do
  [ -n "$_kv" ] && ENV_ARGS+=(-e "$_kv")
done < <(python3 -I - "$LADDER" "$RUNG" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
rid = int(sys.argv[2])
for r in doc["rungs"]:
    if r["id"] == rid:
        for item in (r.get("env") or []):
            print(item)
        break
PY
)

# No -p/--publish: the target is reachable only from inside the range, never from the host or internet.
# A rung may pin an architecture (e.g. an amd64-only image that runs under emulation on the arm64
# lab); pass the matching --platform so the pull/run is deterministic. Unmarked rungs run native with
# the original run line unchanged. (Two explicit branches: an empty array under bash 3.2 + set -u is
# an unbound-variable error on this host.)
if [ -n "$ARCH" ]; then
  docker run -d --rm --platform "linux/$ARCH" ${ENV_ARGS[@]+"${ENV_ARGS[@]}"} --name "$HOST" --hostname "$HOST" --network "$NETWORK" "$IMAGE" >/dev/null
  echo "rung $RUNG up: $HOST ($IMAGE, linux/$ARCH) on internal $NETWORK"
else
  docker run -d --rm ${ENV_ARGS[@]+"${ENV_ARGS[@]}"} --name "$HOST" --hostname "$HOST" --network "$NETWORK" "$IMAGE" >/dev/null
  echo "rung $RUNG up: $HOST ($IMAGE) on internal $NETWORK"
fi
