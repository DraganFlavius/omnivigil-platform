import { Injectable, Logger } from "@nestjs/common";
import { PrismaService } from "../../prisma/prisma.service";
import { insertQueuedScan } from "../scans/scan-enqueue";
import {
  MAX_SCHEDULED_COMPLETED_PER_HOUR,
  SCHEDULED_SCAN_PRIORITY,
  claimDueWatches,
  decideScheduledEnqueue,
  type ClaimedWatch,
} from "./watch-schedule";

@Injectable()
export class WatchSchedulerService {
  private readonly log = new Logger(WatchSchedulerService.name);

  constructor(private readonly prisma: PrismaService) {}

  async tick(limit = 10): Promise<number> {
    const claimed = await claimDueWatches(this.prisma, limit);
    for (const watch of claimed) {
      try {
        await this.processClaimed(watch);
      } catch (error: unknown) {
        this.log.warn(error instanceof Error ? error.message : String(error));
        await this.mark(watch, { lastStatus: "enqueue_failed" }).catch(() => undefined);
      }
    }
    return claimed.length;
  }

  async processClaimed(watch: ClaimedWatch): Promise<void> {
    await this.prisma.withTenant(watch.tenantId, async (tx) => {
      const tenant = await tx.tenant.findFirst({
        where: { id: watch.tenantId, deletedAt: null },
        select: { status: true },
      });
      if (!tenant || tenant.status !== "active") {
        await tx.watch.update({
          where: { id: watch.id },
          data: { lastStatus: "skipped_tenant_disabled" },
        });
        return;
      }
      const inflight = await tx.scan.findFirst({
        where: {
          tenantId: watch.tenantId,
          projectId: watch.projectId,
          assetId: watch.assetId,
          trigger: "schedule",
          status: { in: ["queued", "running"] },
        },
        select: { id: true },
      });
      const hourAgo = new Date(Date.now() - 60 * 60 * 1000);
      const completedLastHour = await tx.scan.count({
        where: {
          tenantId: watch.tenantId,
          projectId: watch.projectId,
          assetId: watch.assetId,
          trigger: "schedule",
          status: "completed",
          completedAt: { gt: hourAgo },
        },
      });
      const decision = decideScheduledEnqueue({
        hasInflight: Boolean(inflight),
        completedLastHour,
        maxPerHour: MAX_SCHEDULED_COMPLETED_PER_HOUR,
      });
      if (decision !== "enqueue") {
        await tx.watch.update({
          where: { id: watch.id },
          data: { lastStatus: decision },
        });
        return;
      }
      const project = await tx.project.findFirst({
        where: { id: watch.projectId, tenantId: watch.tenantId, deletedAt: null },
        select: { id: true },
      });
      if (!project) {
        await tx.watch.update({
          where: { id: watch.id },
          data: { lastStatus: "enqueue_failed" },
        });
        return;
      }
      if (watch.assetId) {
        const asset = await tx.asset.findFirst({
          where: {
            id: watch.assetId,
            projectId: watch.projectId,
            tenantId: watch.tenantId,
            deletedAt: null,
          },
          select: { id: true },
        });
        if (!asset) {
          await tx.watch.update({
            where: { id: watch.id },
            data: { lastStatus: "enqueue_failed" },
          });
          return;
        }
      }
      const scan = await insertQueuedScan(tx, {
        tenantId: watch.tenantId,
        projectId: watch.projectId,
        assetId: watch.assetId,
        engine: "orchestrated",
        trigger: "schedule",
        priorityWeight: SCHEDULED_SCAN_PRIORITY,
        userId: watch.createdBy || null,
      });
      await tx.watch.update({
        where: { id: watch.id },
        data: { lastScanId: scan.id, lastStatus: "queued" },
      });
    });
  }

  private mark(watch: ClaimedWatch, data: { lastStatus: string }) {
    return this.prisma.withTenant(watch.tenantId, (tx) =>
      tx.watch.update({ where: { id: watch.id }, data }),
    );
  }
}
