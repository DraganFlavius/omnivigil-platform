import { Injectable } from "@nestjs/common";
import {
  AppError,
  createWatchSchema,
  type AuthenticatedPrincipal,
  type Watch,
  type WatchCadence,
} from "@omnivigil/core";
import { PrismaService } from "../../prisma/prisma.service";
import { nextWatchRunAt } from "./watch-schedule";

@Injectable()
export class WatchesService {
  constructor(private readonly prisma: PrismaService) {}

  async create(principal: AuthenticatedPrincipal, input: unknown): Promise<Watch> {
    const data = createWatchSchema.parse(input);
    const assetId = data.assetId ?? null;
    const nextRunAt = nextWatchRunAt(new Date(), data.cadence);
    const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const project = await tx.project.findFirst({
        where: { id: data.projectId, tenantId: principal.tenantId, deletedAt: null },
      });
      if (!project) throw new AppError("not_found", "project not found");
      if (assetId) {
        const asset = await tx.asset.findFirst({
          where: {
            id: assetId,
            projectId: data.projectId,
            tenantId: principal.tenantId,
            deletedAt: null,
          },
        });
        if (!asset) throw new AppError("not_found", "asset not found");
      }
      const dup = await tx.watch.findFirst({
        where: {
          tenantId: principal.tenantId,
          projectId: data.projectId,
          assetId,
          disabledAt: null,
        },
      });
      if (dup) throw new AppError("conflict", "watch already exists for this project and asset");
      const created = await tx.watch.create({
        data: {
          tenantId: principal.tenantId,
          projectId: data.projectId,
          assetId,
          cadence: data.cadence,
          nextRunAt,
          createdBy: principal.userId,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "watch.create",
          entityType: "watch",
          entityId: created.id,
          metadata: { projectId: data.projectId, assetId, cadence: data.cadence },
        },
      });
      return created;
    });
    return toWatch(row);
  }

  async list(principal: AuthenticatedPrincipal): Promise<Watch[]> {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.watch.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
      }),
    );
    return rows.map(toWatch);
  }

  async disable(principal: AuthenticatedPrincipal, id: string): Promise<{ id: string; disabledAt: Date }> {
    const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const existing = await tx.watch.findFirst({
        where: { id, tenantId: principal.tenantId, disabledAt: null },
      });
      if (!existing) throw new AppError("not_found", "watch not found");
      const updated = await tx.watch.update({
        where: { id },
        data: { disabledAt: new Date() },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "watch.disable",
          entityType: "watch",
          entityId: updated.id,
          metadata: { projectId: existing.projectId, assetId: existing.assetId },
        },
      });
      return updated;
    });
    return { id: row.id, disabledAt: row.disabledAt! };
  }
}

function toWatch(row: {
  id: string;
  tenantId: string;
  projectId: string;
  assetId: string | null;
  cadence: WatchCadence;
  nextRunAt: Date;
  lastScanId: string | null;
  lastStatus: string | null;
  createdBy: string;
  createdAt: Date;
  disabledAt: Date | null;
}): Watch {
  return {
    id: row.id,
    tenantId: row.tenantId,
    projectId: row.projectId,
    assetId: row.assetId,
    cadence: row.cadence,
    nextRunAt: row.nextRunAt,
    lastScanId: row.lastScanId,
    lastStatus: row.lastStatus,
    createdBy: row.createdBy,
    createdAt: row.createdAt,
    disabledAt: row.disabledAt,
  };
}
