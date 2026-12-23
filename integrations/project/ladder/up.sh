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

# No -p/--publish: the target is reachable only from inside the range, never from the host or internet.
docker run -d --rm --name "$HOST" --hostname "$HOST" --network "$NETWORK" "$IMAGE" >/dev/null
echo "rung $RUNG up: $HOST ($IMAGE) on internal $NETWORK"
