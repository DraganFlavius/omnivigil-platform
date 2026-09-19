import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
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
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";
import { enforcePilotScanQuota } from "../tenants/pilot-quota";
import { assertTenantCanScan } from "../tenants/tenant-active";
import { insertQueuedScan } from "./scan-enqueue";
import { assertAssetOwnershipForScan } from "./scan-ownership";
import { assetHasScanSources, scanNoSourcesError } from "./scan-errors";

const SOURCEFUL_TYPES = new Set(["web_app", "api", "repository"]);

export interface ScanPage {
  items: Scan[];
  page: number;
  pageSize: number;
  total: number;
}

@Injectable()
export class ScansService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async create(principal: AuthenticatedPrincipal, input: unknown): Promise<Scan> {
    const data = createScanSchema.parse(input);
    if (data.sources) {
      if (!data.assetId) {
        throw new AppError("validation_error", "sources require assetId");
      }
      await this.prisma.withTenant(principal.tenantId, async (tx) => {
        const asset = await tx.asset.findFirst({
          where: {
            id: data.assetId,
            projectId: data.projectId,
            tenantId: principal.tenantId,
            deletedAt: null,
          },
        });
        if (!asset) throw new AppError("not_found", "asset not found");
        const prior = (asset.config ?? {}) as Record<string, unknown>;
        await tx.asset.update({
          where: { id: asset.id },
          data: { config: { ...prior, sources: data.sources } as object, updatedBy: principal.userId },
        });
      });
    }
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
      const tenant = await tx.tenant.findFirst({
        where: { id: opts.tenantId, deletedAt: null },
        select: { status: true, suspendedAt: true, deletedAt: true },
      });
      assertTenantCanScan(tenant);
      await enforcePilotScanQuota(tx, opts.tenantId);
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
        assertAssetOwnershipForScan(asset, this.config.get("OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS") === true);
        if (opts.engine === "blockchain" && asset.type !== "contract") {
          throw new AppError("validation_error", "blockchain engine can only scan contract assets");
        }
        if (opts.engine === "traditional" && asset.type === "contract") {
          throw new AppError(
            "validation_error",
            "traditional engine cannot scan contract assets; use the blockchain engine",
          );
        }
        if (
          (opts.engine === "traditional" || opts.engine === "orchestrated") &&
          SOURCEFUL_TYPES.has(asset.type) &&
          !assetHasScanSources(asset.config)
        ) {
          throw scanNoSourcesError();
        }
      }
      return insertQueuedScan(tx, {
        tenantId: opts.tenantId,
        projectId: opts.projectId,
        assetId: opts.assetId ?? null,
        engine: opts.engine,
        trigger: opts.trigger,
        priorityWeight: opts.priorityWeight ?? 5,
        profile: opts.profile ?? "standard",
        userId: opts.userId,
      });
    });

    // OMNIVIGIL_SCAN_SYNC is unused: HTTP never runs engines. A worker must lease the row.
    return toScan(row);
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
