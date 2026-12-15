#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose="$root/runs/tools/guac-v1.1.0/guac-demo-compose.yaml"
[[ -f "$compose" ]] || { echo 'Run scripts/install-guac.sh first.' >&2; exit 1; }
docker compose -f "$compose" -p bear-guac up -d
for attempt in $(seq 1 60); do
  if curl --fail --silent http://localhost:8080/healthz >/dev/null; then
    echo 'Full GUAC stack is healthy at http://localhost:8080'
    echo 'This starts the optional deps.dev collector and certifiers; stop them when finished.'
    exit 0
  fi
  sleep 2
done
echo 'GUAC did not become healthy. Inspect docker compose logs.' >&2
docker compose -f "$compose" -p bear-guac logs --tail=80 >&2
exit 1
