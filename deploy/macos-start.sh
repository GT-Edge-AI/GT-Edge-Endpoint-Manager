#!/bin/bash
# GT Edge Endpoint Manager on macOS: started at boot by launchd (ai.gtedge.endpoint-manager) as the Docker user.
# Waits for Docker (starting Colima if that is what this Mac uses), then starts the stack.
cd "$(dirname "$0")/.." || exit 1
prof=(); [[ "${1:-}" == cloudflare ]] && prof=(--profile cloudflare)
if command -v colima >/dev/null 2>&1 && ! docker info >/dev/null 2>&1; then colima start >/dev/null 2>&1 || true; fi
for _ in $(seq 1 120); do docker info >/dev/null 2>&1 && break; sleep 5; done
docker info >/dev/null 2>&1 || { echo "$(date -u +%FT%TZ) Docker did not start in 10 minutes"; exit 1; }
exec docker compose "${prof[@]}" up -d
