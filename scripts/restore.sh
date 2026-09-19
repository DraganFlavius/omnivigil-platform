#!/usr/bin/env bash
# Restore OmniVigil dump as the table owner (never omnivigil_app).
# Usage:
#   MIGRATE_DATABASE_URL=postgresql://omnivigil:...@host/omnivigil ./scripts/restore.sh artifacts/backups/omnivigil-….sql.gz
#   ./scripts/restore.sh --dry-run artifacts/backups/omnivigil-….sql.gz
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec node "$ROOT/scripts/restore.mjs" "$@"
