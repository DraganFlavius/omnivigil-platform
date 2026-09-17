import { Injectable } from "@nestjs/common";
import {
  AppError,
  createScanSchema,
  listScansQuerySchema,
  type AuthenticatedPrincipal,
  type Scan,
  type ScanEngine,
  type WorkflowTrigger,
} from "@omnivigil/core";
import { toScan, toWorkflowRun } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";

export interface ScanPage {
  items: Scan[];
  page: number;
  pageSize: number;
  total: number;
}

@Injectable()
export class ScansService {
  constructor(private readonly prisma: PrismaService) {}

  async create(principal: AuthenticatedPrincipal, input: unknown): Promise<Scan> {
    const data = createScanSchema.parse(input);
    return this.enqueue({
      tenantId: principal.tenantId,
      userId: principal.userId,
      projectId: data.projectId,
      assetId: data.assetId ?? null,
      engine: data.engine,
      trigger: data.trigger ?? "api",
      priorityWeight: data.priorityWeight,
      profile: data.profile,
    });
  }

  async enqueue(opts: {
    tenantId: string;
    userId: string | null;
    projectId: string;
    assetId?: string | null;
    engine: ScanEngine;
    trigger: WorkflowTrigger;
    priorityWeight?: number;
    profile?: import("@omnivigil/core").ScanProfile;
  }): Promise<Scan> {
    const row = await this.prisma.withTenant(opts.tenantId, async (tx) => {
      const project = await tx.project.findFirst({
        where: { id: opts.projectId, tenantId: opts.tenantId, deletedAt: null },
      });
      if (!project) {
        throw new AppError("not_found", "project not found");
      }
      if (opts.assetId) {
        const asset = await tx.asset.findFirst({
          where: {
            id: opts.assetId,
            projectId: opts.projectId,
            tenantId: opts.tenantId,
            deletedAt: null,
          },
        });
        if (!asset) {
          throw new AppError("not_found", "asset not found");
        }
        if (opts.engine === "blockchain" && asset.type !== "contract") {
          throw new AppError("validation_error", "blockchain engine can only scan contract assets");
        }
        if (opts.engine === "traditional" && asset.type === "contract") {
          throw new AppError(
            "validation_error",
            "traditional engine cannot scan contract assets; use the blockchain engine",
          );
        }
      }
      return tx.scan.create({
        data: {
          tenantId: opts.tenantId,
          projectId: opts.projectId,
          assetId: opts.assetId ?? null,
          engine: opts.engine,
          trigger: opts.trigger,
          status: "queued",
          priorityWeight: opts.priorityWeight ?? 5,
          profile: opts.profile ?? "standard",
          createdBy: opts.userId,
          updatedBy: opts.userId,
        },
      });
    });

    if (process.env.OMNIVIGIL_SCAN_SYNC === "true") {
      return this.waitForTerminal(opts.tenantId, row.id);
    }
    return toScan(row);
  }

  private async waitForTerminal(tenantId: string, scanId: string): Promise<Scan> {
    const deadline = Date.now() + 120_000;
    while (Date.now() < deadline) {
      const fresh = await this.prisma.withTenant(tenantId, (tx) =>
        tx.scan.findFirst({ where: { id: scanId, tenantId } }),
      );
      if (!fresh) throw new AppError("not_found", "scan not found");
      if (fresh.status === "completed" || fresh.status === "failed" || fresh.status === "cancelled") {
        return toScan(fresh);
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    throw new AppError("internal", "scan did not reach a terminal status before timeout");
  }

  async list(principal: AuthenticatedPrincipal, rawQuery: unknown): Promise<ScanPage> {
    const query = listScansQuerySchema.parse(rawQuery);
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const where = {
        tenantId: principal.tenantId,
        ...(query.projectId ? { projectId: query.projectId } : {}),
      };
      const [total, rows] = await Promise.all([
        tx.scan.count({ where }),
        tx.scan.findMany({
          where,
          orderBy: { createdAt: "desc" },
          skip: (query.page - 1) * query.pageSize,
          take: query.pageSize,
        }),
      ]);
      return {
        items: rows.map(toScan),
        page: query.page,
        pageSize: query.pageSize,
        total,
      };
    });
  }

  async get(principal: AuthenticatedPrincipal, id: string): Promise<Scan> {
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.scan.findFirst({
        where: { id, tenantId: principal.tenantId },
      }),
    );
    if (!row) {
      throw new AppError("not_found", "scan not found");
    }
    return toScan(row);
  }

  async workflow(principal: AuthenticatedPrincipal, scanId: string) {
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.workflowRun.findFirst({
        where: { scanId, tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
      }),
    );
    if (!row) {
      throw new AppError("not_found", "workflow run not found");
    }
    return toWorkflowRun(row);
  }
}
