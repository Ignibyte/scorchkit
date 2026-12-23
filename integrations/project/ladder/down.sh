#!/usr/bin/env bash
# TICKET-123 - tear down a ladder rung's target. Usage: ladder/down.sh <rung-id>
# Disposable: removes the rung's container so each climb starts from a clean target.
set -euo pipefail

RUNG="${1:?usage: down.sh <rung-id>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
LADDER="$HERE/ladder.json"

HOST="$(python3 -I - "$LADDER" "$RUNG" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
for r in doc["rungs"]:
    if r["id"] == int(sys.argv[2]):
        print(r["host"]); sys.exit(0)
sys.exit("no rung %s" % sys.argv[2])
PY
)"

if docker inspect "$HOST" >/dev/null 2>&1; then
  docker rm -f "$HOST" >/dev/null
  echo "rung $RUNG down: removed $HOST"
else
  echo "rung $RUNG target $HOST not running"
fi
