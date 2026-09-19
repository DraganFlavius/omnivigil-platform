#!/usr/bin/env bash
# Validate docker-compose.prod-sim.yml role split (no docker required).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec node "$ROOT/scripts/compose-prod-check.mjs" "$@"
