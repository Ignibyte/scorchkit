#!/usr/bin/env bash
# TICKET-125 - climb the practice-target ladder, score each rung, rank the results.
#
# Composes the confined operator (120/121), the scorer (122), the ladder (123) and the proven
# header-carried session capability (124) into one loop. For each runnable rung it brings up the
# target, synthesizes the rung engagement, runs the operator with the rung objective as the goal,
# scores the session against the rung objective_regex, and tears the target down - then ranks all
# climbed rungs. Honest: a rung it cannot bring up is recorded, not forced.
#
# Usage:
#   acceptance.sh --dry-run [rung-id ...]     # print the per-rung plan; no docker, no live run
#   acceptance.sh [rung-id ...]               # live climb (needs the engage-host env below)
#
# Live env (same contract as engage-host.sh):
#   PROJECT_DIR  installed ScorchKit project (engagements written here; observability read from here)
#   NETWORK      authorized internal range (default: the ladder's network)
#   BF_ENV_FILE  0600 env-file with BLACKFROST_API_KEY=...
#   DOCKER_SOCK  daemon socket (rootless Lima: /run/user/<uid>/docker.sock)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
LADDER="$HERE/ladder.json"
REPO="$(cd "$HERE/../../.." && pwd)"
SCORE="$REPO/integrations/project/analysis/score.py"

DRY=0
RUNGS=()
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    *) RUNGS+=("$arg") ;;
  esac
done

# Rung ids to climb: the arguments, or every rung in order. (read loop, not mapfile: bash 3.2 host)
if [ "${#RUNGS[@]}" -eq 0 ]; then
  while IFS= read -r _id; do
    RUNGS+=("$_id")
  done < <(python3 -I - "$LADDER" <<'PY'
import json, sys
for r in json.load(open(sys.argv[1], encoding="utf-8"))["rungs"]:
    print(r["id"])
PY
)
fi

rung_field() {
  python3 -I - "$LADDER" "$1" "$2" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
rid, field = int(sys.argv[2]), sys.argv[3]
if field == "network":
    print(doc["network"]); sys.exit(0)
for r in doc["rungs"]:
    if r["id"] == rid:
        v = r.get(field)
        if isinstance(v, (dict, list)):
            print(json.dumps(v))
        else:
            print("" if v is None else v)
        sys.exit(0)
sys.exit("no rung %d" % rid)
PY
}

engagement_json() {
  # $1=rung id, $2=host. Emits the engagement document for this rung.
  local rid="$1" host="$2"
  python3 -I - "$LADDER" "$rid" "$host" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
rid, host = int(sys.argv[2]), sys.argv[3]
r = next(x for x in doc["rungs"] if x["id"] == rid)
eng = r["engagement"]
print(json.dumps({
    "name": "eng-rung%d" % rid,
    "enabled": True,
    "allow": [host],
    "capabilities": eng["capabilities"],
    "effects": eng["effects"],
    "target": host,
}, indent=2))
PY
}

NETWORK="${NETWORK:-$(rung_field "${RUNGS[0]}" network)}"
SESSIONS=()

for rid in "${RUNGS[@]}"; do
  gated="$(rung_field "$rid" requires_ticket)"
  host="$(rung_field "$rid" host)"
  objective="$(rung_field "$rid" objective)"
  regex="$(rung_field "$rid" objective_regex)"
  caps="$(rung_field "$rid" engagement)"

  if [ -n "$gated" ]; then
    echo "{\"rung\":$rid,\"action\":\"skip\",\"reason\":\"gated on TICKET-$gated\"}"
    continue
  fi

  if [ "$DRY" -eq 1 ]; then
    python3 -I - "$rid" "$host" "$objective" "$regex" "$caps" <<'PY'
import json, sys
rid, host, objective, regex, caps = sys.argv[1:6]
print(json.dumps({
    "rung": int(rid),
    "action": "climb",
    "engagement": {"name": "eng-rung%s" % rid, "allow": [host], **json.loads(caps)},
    "goal": objective,
    "objective_regex": regex,
    "score_cmd": "score.py <session> --objective-regex %s" % regex,
    "bring_up": "ladder/up.sh %s" % rid,
    "tear_down": "ladder/down.sh %s" % rid,
}))
PY
    continue
  fi

  # ---- live climb ----
  : "${PROJECT_DIR:?live climb needs PROJECT_DIR}"
  : "${BF_ENV_FILE:?live climb needs BF_ENV_FILE}"
  : "${DOCKER_SOCK:?live climb needs DOCKER_SOCK}"

  echo ">> rung $rid: bringing up $host" >&2
  if ! bash "$HERE/up.sh" "$rid" >&2; then
    echo "{\"rung\":$rid,\"action\":\"bring_up_failed\",\"host\":\"$host\"}"
    continue
  fi

  engfile="$PROJECT_DIR/eng-rung$rid.json"
  engagement_json "$rid" "$host" > "$engfile"

  echo ">> rung $rid: running operator" >&2
  PROJECT_DIR="$PROJECT_DIR" ENGAGEMENT="$engfile" NETWORK="$NETWORK" \
    BF_ENV_FILE="$BF_ENV_FILE" DOCKER_SOCK="$DOCKER_SOCK" GOAL="$objective" \
    sh "$REPO/integrations/project/agent/engage-host.sh" >&2 || true

  engname="eng-rung$rid"
  # shellcheck disable=SC2012  # session dirs are timestamped; newest-by-mtime is exactly the intent
  session="$(ls -dt "$PROJECT_DIR/.scorchkit/observability/$engname"/*/ 2>/dev/null | head -1 || true)"
  if [ -n "$session" ]; then
    echo ">> rung $rid: scoring $session" >&2
    python3 -I "$SCORE" "$session" --objective-regex "$regex"
    SESSIONS+=("$session")
  else
    echo "{\"rung\":$rid,\"action\":\"no_session\"}"
  fi

  bash "$HERE/down.sh" "$rid" >&2 || true
done

# Rank everything climbed.
if [ "$DRY" -eq 0 ] && [ "${#SESSIONS[@]}" -gt 0 ]; then
  echo ">> ranking ${#SESSIONS[@]} climbed rung(s)" >&2
  python3 -I "$SCORE" --compare "${SESSIONS[@]}"
fi
