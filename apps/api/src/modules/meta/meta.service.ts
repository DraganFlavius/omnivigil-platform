import { Injectable } from "@nestjs/common";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import { PrismaService } from "../../prisma/prisma.service";
import { DEFAULT_WORKER_ID, isWorkerAlive } from "./worker-heartbeat";

export { isWorkerAlive, WORKER_STALE_MS } from "./worker-heartbeat";

export interface WorkerStatus {
  alive: boolean;
  lastHeartbeatAt: string | null;
  inFlight: number;
  queuedCount: number;
}

@Injectable()
export class MetaService {
  constructor(private readonly prisma: PrismaService) {}

  async worker(principal: AuthenticatedPrincipal): Promise<WorkerStatus> {
    const row = await this.prisma.workerHeartbeat.findUnique({
      where: { id: DEFAULT_WORKER_ID },
    });
    const lastHeartbeatAt = row?.heartbeatAt ?? null;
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
      inFlight: counts.inFlight,
      queuedCount: counts.queuedCount,
    };
  }
}
