#!/usr/bin/env bash
# Spawn engine-child.js under gVisor runsc (Prompt 46). Linux only.
# Usage: runsc-engine-child.sh <engine-child.js> <job.json>
# Env: OMNIVIGIL_RUNSC_BIN, OMNIVIGIL_NODE_BIN (optional).
set -euo pipefail
SCRIPT="${1:?engine-child.js path required}"
JOB="${2:?job.json path required}"
JOB_DIR="$(cd "$(dirname "$JOB")" && pwd)"
SCRIPT="$(cd "$(dirname "$SCRIPT")" && pwd)/$(basename "$SCRIPT")"
NODE="${OMNIVIGIL_NODE_BIN:-$(command -v node)}"
RUNSC="${OMNIVIGIL_RUNSC_BIN:-runsc}"
VOLUMES=(--volume "${JOB_DIR}:${JOB_DIR}" --volume "${NODE}:${NODE}" --volume "${SCRIPT}:${SCRIPT}")
if command -v solc >/dev/null 2>&1; then
  SOLC="$(command -v solc)"
  VOLUMES+=(--volume "${SOLC}:${SOLC}")
fi
exec "$RUNSC" --network=none --rootless=true do \
  --quiet \
  --force-overlay=false \
  --cwd "$JOB_DIR" \
  "${VOLUMES[@]}" \
  -- "$NODE" "$SCRIPT" "$JOB"
