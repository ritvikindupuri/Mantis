#!/usr/bin/env bash
# Create or remove a deliberately misconfigured but harmless local lab container
# for demonstrating Mantis runtime checks.
#
# The container runs as root with SYS_ADMIN and NET_ADMIN added, has no resource
# limits, keeps a writable root filesystem, publishes port 8088 on 127.0.0.1 only,
# and bind-mounts a temporary directory read-only. It is never started with
# --privileged and never mounts the Docker socket.
set -euo pipefail

NAME="mantis-lab-risky"
IMAGE="alpine:3.20"
BIND_DIR="${MANTIS_LAB_BIND_DIR:-/tmp/mantis-lab-bind}"
export DOCKER_HOST="${DOCKER_HOST:-unix:///run/claimbridge-docker.sock}"

usage() {
  echo "Usage: $0 up|down" >&2
  exit 2
}

case "${1:-}" in
  up)
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
      docker pull "$IMAGE"
    fi
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    mkdir -p "$BIND_DIR"
    printf 'Harmless lab fixture for Mantis runtime checks.\n' > "$BIND_DIR/README.txt"
    docker run -d \
      --name "$NAME" \
      --user root \
      --cap-add SYS_ADMIN \
      --cap-add NET_ADMIN \
      -p 127.0.0.1:8088:80 \
      -v "$BIND_DIR:/lab-data:ro" \
      --label managed-by=mantis-lab \
      "$IMAGE" sleep infinity >/dev/null
    echo "Started $NAME from $IMAGE."
    docker ps --filter "name=^${NAME}$" --format '{{.Names}}  {{.Image}}  {{.Status}}  {{.Ports}}'
    ;;
  down)
    if docker rm -f "$NAME" >/dev/null 2>&1; then
      echo "Removed $NAME."
    else
      echo "$NAME is not present."
    fi
    rm -rf -- "$BIND_DIR"
    ;;
  *)
    usage
    ;;
esac
