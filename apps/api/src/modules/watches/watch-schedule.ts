import type { WatchCadence } from "@omnivigil/core";

/** Postgres claim used by the worker. Must contain FOR UPDATE SKIP LOCKED. */
export const CLAIM_DUE_WATCHES_SQL = `UPDATE public.watches AS w
SET next_run_at = CASE w.cadence
      WHEN 'hourly' THEN pg_catalog.now() + interval '1 hour'
      WHEN 'daily' THEN pg_catalog.now() + interval '1 day'
      WHEN 'weekly' THEN pg_catalog.now() + interval '7 days'
    END
FROM (
  SELECT s.id
  FROM public.watches s
  INNER JOIN public.tenants t ON t.id = s.tenant_id
  WHERE s.disabled_at IS NULL
    AND s.next_run_at <= pg_catalog.now()
    AND t.deleted_at IS NULL
    AND t.status = 'active'
  ORDER BY s.next_run_at ASC
  FOR UPDATE OF s SKIP LOCKED
  LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 10), 50))
) AS due
WHERE w.id = due.id
RETURNING w.id, w.tenant_id, w.project_id, w.asset_id, w.cadence::text, w.created_by, w.next_run_at`;

export const CLAIM_DUE_WATCHES_CALL = `SELECT id, tenant_id, project_id, asset_id, cadence, created_by, next_run_at FROM claim_due_watches($1::int)`;

export const MAX_SCHEDULED_COMPLETED_PER_HOUR = 2;
export const SCHEDULED_SCAN_PRIORITY = 1;
export const DEFAULT_WATCH_CLAIM_LIMIT = 10;

export type ScheduledEnqueueDecision = "enqueue" | "skipped_inflight" | "rate_limited";

export interface ClaimedWatch {
  id: string;
  tenantId: string;
  projectId: string;
  assetId: string | null;
  cadence: WatchCadence;
  createdBy: string;
  nextRunAt: Date;
}

export function nextWatchRunAt(from: Date, cadence: WatchCadence): Date {
  const ms = cadence === "hourly" ? 3_600_000 : cadence === "daily" ? 86_400_000 : 7 * 86_400_000;
  return new Date(from.getTime() + ms);
}

export function decideScheduledEnqueue(opts: {
  hasInflight: boolean;
  completedLastHour: number;
  maxPerHour?: number;
}): ScheduledEnqueueDecision {
  if (opts.hasInflight) return "skipped_inflight";
  if (opts.completedLastHour >= (opts.maxPerHour ?? MAX_SCHEDULED_COMPLETED_PER_HOUR)) {
    return "rate_limited";
  }
  return "enqueue";
}

type QueryClient = {
  $queryRawUnsafe: (sql: string, ...values: unknown[]) => Promise<unknown>;
};

function mapClaimRow(row: unknown): ClaimedWatch | null {
  if (!row || typeof row !== "object") return null;
  const record = row as {
    id?: unknown;
    tenant_id?: unknown;
    project_id?: unknown;
    asset_id?: unknown;
    cadence?: unknown;
    created_by?: unknown;
    next_run_at?: unknown;
  };
  const id = typeof record.id === "string" ? record.id : record.id != null ? String(record.id) : "";
  const tenantId =
    typeof record.tenant_id === "string" ? record.tenant_id : record.tenant_id != null ? String(record.tenant_id) : "";
  const projectId =
    typeof record.project_id === "string"
      ? record.project_id
      : record.project_id != null
        ? String(record.project_id)
        : "";
  const cadence = record.cadence;
  if (!id || !tenantId || !projectId || (cadence !== "hourly" && cadence !== "daily" && cadence !== "weekly")) {
    return null;
  }
  return {
    id,
    tenantId,
    projectId,
    assetId:
      typeof record.asset_id === "string" ? record.asset_id : record.asset_id != null ? String(record.asset_id) : null,
    cadence,
    createdBy:
      typeof record.created_by === "string"
        ? record.created_by
        : record.created_by != null
          ? String(record.created_by)
          : "",
    nextRunAt: record.next_run_at instanceof Date ? record.next_run_at : new Date(String(record.next_run_at ?? "")),
  };
}

export async function claimDueWatches(
  db: QueryClient,
  limit = DEFAULT_WATCH_CLAIM_LIMIT,
): Promise<ClaimedWatch[]> {
  const rows = await db.$queryRawUnsafe(CLAIM_DUE_WATCHES_CALL, limit);
  if (!Array.isArray(rows)) return [];
  return rows.flatMap((row) => {
    const mapped = mapClaimRow(row);
    return mapped ? [mapped] : [];
  });
}
