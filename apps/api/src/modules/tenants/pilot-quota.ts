import { AppError } from "@omnivigil/core";

export const PILOT_SCAN_MAX = 20;
export const PILOT_ASSET_MAX = 10;
export const PILOT_SCAN_WINDOW = "24h" as const;
export const PILOT_SCAN_WINDOW_MS = 24 * 60 * 60 * 1000;

export function isPilotTenant(tenant: { pilotEndsAt?: Date | null } | null | undefined): boolean {
  return tenant?.pilotEndsAt != null;
}

export function assertPilotScanQuota(isPilot: boolean, used: number): void {
  if (!isPilot) return;
  if (used >= PILOT_SCAN_MAX) {
    throw new AppError("scan_quota", "scan_quota");
  }
}

export function assertPilotAssetQuota(isPilot: boolean, used: number): void {
  if (!isPilot) return;
  if (used >= PILOT_ASSET_MAX) {
    throw new AppError("asset_quota", "asset_quota");
  }
}

type QuotaTx = {
  tenant: {
    findFirst: (args: {
      where: { id: string; deletedAt: null };
      select: { pilotEndsAt: true };
    }) => Promise<{ pilotEndsAt: Date | null } | null>;
  };
  scan: {
    count: (args: { where: { tenantId: string; createdAt: { gte: Date } } }) => Promise<number>;
  };
  asset: {
    count: (args: { where: { tenantId: string; deletedAt: null } }) => Promise<number>;
  };
};

export async function enforcePilotScanQuota(tx: Pick<QuotaTx, "tenant" | "scan">, tenantId: string, now = new Date()): Promise<void> {
  const tenant = await tx.tenant.findFirst({
    where: { id: tenantId, deletedAt: null },
    select: { pilotEndsAt: true },
  });
  if (!isPilotTenant(tenant)) return;
  const used = await tx.scan.count({
    where: { tenantId, createdAt: { gte: new Date(now.getTime() - PILOT_SCAN_WINDOW_MS) } },
  });
  assertPilotScanQuota(true, used);
}

export async function enforcePilotAssetQuota(tx: Pick<QuotaTx, "tenant" | "asset">, tenantId: string): Promise<void> {
  const tenant = await tx.tenant.findFirst({
    where: { id: tenantId, deletedAt: null },
    select: { pilotEndsAt: true },
  });
  if (!isPilotTenant(tenant)) return;
  const used = await tx.asset.count({
    where: { tenantId, deletedAt: null },
  });
  assertPilotAssetQuota(true, used);
}

export interface QuotaSnapshot {
  scans: { used: number; max: number | null; window: typeof PILOT_SCAN_WINDOW };
  assets: { used: number; max: number | null };
}

export function quotaSnapshot(opts: { isPilot: boolean; scansUsed: number; assetsUsed: number }): QuotaSnapshot {
  return {
    scans: {
      used: opts.scansUsed,
      max: opts.isPilot ? PILOT_SCAN_MAX : null,
      window: PILOT_SCAN_WINDOW,
    },
    assets: {
      used: opts.assetsUsed,
      max: opts.isPilot ? PILOT_ASSET_MAX : null,
    },
  };
}
