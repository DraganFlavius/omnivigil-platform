#!/usr/bin/env bash
# Dump OmniVigil Postgres as the table owner (never omnivigil_app).
# Usage:
#   MIGRATE_DATABASE_URL=postgresql://omnivigil:...@host/omnivigil ./scripts/backup.sh
#   ./scripts/backup.sh --dry-run
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec node "$ROOT/scripts/backup.mjs" "$@"
