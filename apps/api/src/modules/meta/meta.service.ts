import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { AppError, type AuthenticatedPrincipal } from "@omnivigil/core";
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";
import {
  isPilotTenant,
  PILOT_SCAN_WINDOW_MS,
  quotaSnapshot,
  type QuotaSnapshot,
} from "../tenants/pilot-quota";
import { DEFAULT_WORKER_ID, isWorkerAlive } from "./worker-heartbeat";

export { isWorkerAlive, WORKER_STALE_MS } from "./worker-heartbeat";

export interface WorkerStatus {
  alive: boolean;
  lastHeartbeatAt: string | null;
  gcLastAt?: string | null;
  inFlight: number;
  queuedCount: number;
}

export interface MetaFlags {
  allowUnverifiedAssets: boolean;
}

@Injectable()
export class MetaService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  flags(): MetaFlags {
    return { allowUnverifiedAssets: this.config.get("OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS") === true };
  }

  async quota(principal: AuthenticatedPrincipal): Promise<QuotaSnapshot> {
    const tenant = await this.prisma.tenant.findFirst({
      where: { id: principal.tenantId, deletedAt: null },
      select: { pilotEndsAt: true },
    });
    if (!tenant) throw new AppError("not_found", "tenant not found");
    const windowStart = new Date(Date.now() - PILOT_SCAN_WINDOW_MS);
    const counts = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const [scansUsed, assetsUsed] = await Promise.all([
        tx.scan.count({
          where: { tenantId: principal.tenantId, createdAt: { gte: windowStart } },
        }),
        tx.asset.count({
          where: { tenantId: principal.tenantId, deletedAt: null },
        }),
      ]);
      return { scansUsed, assetsUsed };
    });
    return quotaSnapshot({
      isPilot: isPilotTenant(tenant),
      scansUsed: counts.scansUsed,
      assetsUsed: counts.assetsUsed,
    });
  }

  async worker(principal: AuthenticatedPrincipal): Promise<WorkerStatus> {
    const row = await this.prisma.workerHeartbeat.findUnique({
      where: { id: DEFAULT_WORKER_ID },
    });
    const lastHeartbeatAt = row?.heartbeatAt ?? null;
    const gcLastAt = row?.gcLastAt ?? null;
    const counts = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const where = { tenantId: principal.tenantId };
      const [inFlight, queuedCount] = await Promise.all([
        tx.scan.count({ where: { ...where, status: "running" } }),
        tx.scan.count({ where: { ...where, status: "queued" } }),
      ]);
      return { inFlight, queuedCount };
    });
    return {
      alive: isWorkerAlive(lastHeartbeatAt),
      lastHeartbeatAt: lastHeartbeatAt ? lastHeartbeatAt.toISOString() : null,
      gcLastAt: gcLastAt ? gcLastAt.toISOString() : null,
      inFlight: counts.inFlight,
      queuedCount: counts.queuedCount,
    };
  }
}
