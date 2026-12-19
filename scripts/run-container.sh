#!/usr/bin/env bash

# Run the risk-db generator in a container (alternative to docker-compose).
#
# Uses scripts/util_container_engine.sh for engine auto-detection
# (podman preferred, docker fallback).
#
# Optional environment variables:
#   CONTAINER_ENGINE_FORCE  force a specific engine: 'docker' or 'podman'
#   IMAGE                   image tag (default: oxl/risk-db:latest)
#   DATA_DIR                base dir for all mounts (default: <repo>/data)
#   UID / GID               uid/gid the container runs as (default: current user)
#   RISKDB_QUERY_PTR        '0' to skip live PTR-queries (default: '1')

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}/.."
REPO_DIR="$(pwd)"

# shellcheck source=scripts/util_container_engine.sh
source "${SCRIPT_DIR}/util_container_engine.sh"

IMAGE="${IMAGE:-oxl/risk-db:latest}"
DATA_DIR="${DATA_DIR:-$REPO_DIR/data}"

DOWNLOAD_DIR="${DOWNLOAD_DIR:-$DATA_DIR/downloads}"
REPORT_DIR="${REPORT_DIR:-$DATA_DIR/reports}"
OUTPUT_DIR="${OUTPUT_DIR:-$DATA_DIR/output}"
CACHE_DIR="${CACHE_DIR:-$DATA_DIR/cache}"

# split engine args (e.g. podman's '--userns=keep-id') into an array
read -r -a ENGINE_ARGS <<< "$CONTAINER_ENGINE_ARGS"

mkdir -p "$DOWNLOAD_DIR" "$REPORT_DIR" "$OUTPUT_DIR" "$CACHE_DIR"

echo "=> Building image '$IMAGE' using '$CONTAINER_ENGINE'"
"$CONTAINER_ENGINE" build \
  --build-arg "UID=${UID:-$(id -u)}" \
  --build-arg "GID=${GID:-$(id -g)}" \
  --tag "$IMAGE" \
  .

echo '=> Running generator'
"$CONTAINER_ENGINE" run --rm --log-driver=none \
  "${ENGINE_ARGS[@]}" \
  --env "RISKDB_QUERY_PTR=${RISKDB_QUERY_PTR:-1}" \
  --volume "$DOWNLOAD_DIR:/home/riskdb/Downloads:ro" \
  --volume "$REPORT_DIR:/opt/riskdb/src/riskdb/builder/examples:ro" \
  --volume "$OUTPUT_DIR:/opt/riskdb/src/riskdb/builder/build" \
  --volume "$CACHE_DIR:/home/riskdb/.cache" \
  "$IMAGE"

echo "=> Done. Databases written to '$OUTPUT_DIR'"
