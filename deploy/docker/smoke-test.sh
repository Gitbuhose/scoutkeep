#!/usr/bin/env bash
# Starts docker-compose.yml with a local image instead of the published one and checks that the web UI
# and the scanner run and the data ends up in ./data. For CI; needs port 8080 and sudo.
#   deploy/docker/smoke-test.sh scoutkeep:local
set -euo pipefail

image="$1"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
dir="$(mktemp -d)"
cd "$dir"
mkdir data && sudo chown 10001:10001 data
sed "s|image: ghcr.io/.*|image: $image|" "$repo/docker-compose.yml" > docker-compose.yml
grep -qF "image: $image" docker-compose.yml   # the line is still there to replace

cleanup() {
  docker compose logs --tail 40
  docker compose down
  cd / && sudo rm -rf "$dir"
}
trap cleanup EXIT

docker compose up -d --wait --pull never
for _ in $(seq 30); do   # the worker reports a moment after the web UI
  health="$(curl -fsS http://127.0.0.1:8080/healthz)"
  [[ "$health" == *'"worker_running":true'* ]] && break
  sleep 1
done
echo "$health"
[[ "$health" == *'"worker_running":true'* ]]
sudo test -f data/scoutkeep.db
