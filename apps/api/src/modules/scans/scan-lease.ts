import { hostname } from "node:os";

/** Postgres lease used by workers. Must contain FOR UPDATE SKIP LOCKED. */
export const CLAIM_NEXT_SCAN_SQL = `UPDATE scans
SET status = 'running',
    lease_owner = $1,
    lease_until = now() + interval '2 minutes',
    heartbeat_at = now(),
    started_at = COALESCE(started_at, now()),
    attempts = scans.attempts + 1
WHERE id = (
  SELECT id FROM scans
  WHERE status = 'queued'
     OR (status = 'running' AND lease_until < now())
  ORDER BY priority_weight DESC, created_at ASC
  FOR UPDATE SKIP LOCKED
  LIMIT 1
)
RETURNING id, tenant_id, created_by, attempts`;

export const CLAIM_NEXT_SCAN_CALL = `SELECT id, tenant_id, created_by, attempts FROM claim_next_scan($1)`;
export const CLAIM_SCAN_BY_ID_SQL = `UPDATE scans
SET status = 'running',
    lease_owner = $1,
    lease_until = now() + interval '2 minutes',
    heartbeat_at = now(),
    started_at = COALESCE(started_at, now()),
    attempts = scans.attempts + 1
WHERE id = $2::uuid
  AND (
    status = 'queued'
    OR (status = 'running' AND lease_until < now())
  )
RETURNING id, tenant_id, created_by, attempts`;
export const CLAIM_SCAN_BY_ID_CALL = `SELECT id, tenant_id, created_by, attempts FROM claim_scan_by_id($1, $2::uuid)`;

export const MAX_SCAN_ATTEMPTS = 3;
export const SCAN_LEASE_MS = 120_000;
export const SCAN_HEARTBEAT_MS = 30_000;

export function workerId(pid = process.pid, host = hostname()): string {
  return `${host}:${pid}`.slice(0, 160);
}

export interface ClaimedScan {
  id: string;
  tenantId: string;
  createdBy: string | null;
  attempts: number;
}

export function decideScanFailureStatus(attempts: number, maxAttempts = MAX_SCAN_ATTEMPTS): "queued" | "failed" {
  return attempts < maxAttempts ? "queued" : "failed";
}

export async function runClaimedDrain(
  claim: () => Promise<ClaimedScan | null>,
  execute: (scan: ClaimedScan) => Promise<void>,
): Promise<boolean> {
  const claimed = await claim();
  if (!claimed) return false;
  await execute(claimed);
  return true;
}

type QueryClient = {
  $queryRawUnsafe: (sql: string, ...values: unknown[]) => Promise<unknown>;
};

function mapClaimRow(row: unknown): ClaimedScan | null {
  if (!row || typeof row !== "object") return null;
  const record = row as { id?: unknown; tenant_id?: unknown; created_by?: unknown; attempts?: unknown };
  const id = typeof record.id === "string" ? record.id : record.id != null ? String(record.id) : "";
  const tenantId =
    typeof record.tenant_id === "string"
      ? record.tenant_id
      : record.tenant_id != null
        ? String(record.tenant_id)
        : "";
  if (!id || !tenantId) return null;
  return {
    id,
    tenantId,
    createdBy: typeof record.created_by === "string" ? record.created_by : record.created_by != null ? String(record.created_by) : null,
    attempts: Number(record.attempts ?? 0),
  };
}

export async function claimNextScan(db: QueryClient, owner: string): Promise<ClaimedScan | null> {
  const rows = await db.$queryRawUnsafe(CLAIM_NEXT_SCAN_CALL, owner);
  return Array.isArray(rows) ? mapClaimRow(rows[0]) : null;
}

export async function claimScanById(
  db: QueryClient,
  owner: string,
  scanId: string,
): Promise<ClaimedScan | null> {
  const rows = await db.$queryRawUnsafe(CLAIM_SCAN_BY_ID_CALL, owner, scanId);
  return Array.isArray(rows) ? mapClaimRow(rows[0]) : null;
}
