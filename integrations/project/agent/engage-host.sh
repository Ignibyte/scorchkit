#!/bin/sh
# Run the autonomous offensive agent (OMP + blackfrost) INSIDE a container against
# an authorized, contained engagement. The agent brain is containerized; it reaches
# the sealed target ONLY through engine-gated workers, and the engine stays the authority.
#
# Required env:
#   PROJECT_DIR   absolute path of the installed ScorchKit project (mounted at the same path)
#   ENGAGEMENT    absolute path to the engagement JSON inside PROJECT_DIR
#   NETWORK       authorized range network (e.g. sk-range)
#   BF_ENV_FILE   env-file containing BLACKFROST_API_KEY=... (0600; key never baked into the image)
#   DOCKER_SOCK   daemon socket the launcher drives (rootless Lima: /run/user/<uid>/docker.sock;
#                 Docker Desktop: /var/run/docker.sock)
#   GOAL          optional natural-language objective
set -eu
: "${PROJECT_DIR:?}"; : "${ENGAGEMENT:?}"; : "${NETWORK:?}"; : "${BF_ENV_FILE:?}"; : "${DOCKER_SOCK:?}"
LAUNCHER=$(readlink -f "$PROJECT_DIR/scorchkit-project")
exec docker run --rm -i \
  --env-file "$BF_ENV_FILE" \
  -e DOCKER_HOST=unix:///var/run/docker.sock \
  -e PROJECT_DIR="$PROJECT_DIR" -e NETWORK="$NETWORK" -e ENGAGEMENT="$ENGAGEMENT" \
  ${GOAL:+-e GOAL="$GOAL"} \
  -v "$DOCKER_SOCK":/var/run/docker.sock \
  -v "$PROJECT_DIR":"$PROJECT_DIR" \
  -v "$LAUNCHER":"$PROJECT_DIR/scorchkit-project":ro \
  -w "$PROJECT_DIR" \
  scorchkit-agent:1.3.28 engage
