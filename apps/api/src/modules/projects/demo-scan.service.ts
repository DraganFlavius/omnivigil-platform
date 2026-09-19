import { randomBytes } from "node:crypto";
import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  AppError,
  checksumAddress,
  demoScanBodySchema,
  type AuthenticatedPrincipal,
  type DemoScanPack,
} from "@omnivigil/core";
import type { Prisma } from "@prisma/client";
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";
import { ScansService } from "../scans/scans.service";
import { enforcePilotAssetQuota } from "../tenants/pilot-quota";
import { DEMO_PACK_SPECS, loadDemoPackSource } from "./demo-packs";

export interface DemoScanResult {
  scanId: string;
  assetId: string;
}

@Injectable()
export class DemoScanService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly scans: ScansService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async run(
    principal: AuthenticatedPrincipal,
    projectId: string,
    input: unknown,
  ): Promise<DemoScanResult> {
    if (this.config.get("OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS") !== true) {
      throw new AppError("demo_disabled", "demo scan is disabled");
    }
    const { pack } = demoScanBodySchema.parse(input);
    const spec = DEMO_PACK_SPECS[pack];
    const { fileName, content } = loadDemoPackSource(pack);
    const sources: Record<string, string> = { [fileName]: content };
    const assetName = `demo-${pack}`;
    const now = new Date();

    const asset = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const project = await tx.project.findFirst({
        where: { id: projectId, tenantId: principal.tenantId, deletedAt: null },
      });
      if (!project) throw new AppError("not_found", "project not found");

      const existing = await tx.asset.findFirst({
        where: {
          tenantId: principal.tenantId,
          projectId,
          name: assetName,
          deletedAt: null,
        },
      });
      if (existing) {
        const prior = (existing.config ?? {}) as Record<string, unknown>;
        return tx.asset.update({
          where: { id: existing.id },
          data: {
            config: { ...prior, sources } as Prisma.InputJsonValue,
            ownershipStatus: "verified",
            ownershipMethod: "demo_flag",
            ownershipVerifiedAt: now,
            updatedBy: principal.userId,
          },
        });
      }
      await enforcePilotAssetQuota(tx, principal.tenantId);
      return this.createDemoAsset(tx, {
        principal,
        projectId,
        pack,
        assetName,
        sources,
        now,
      });
    });

    const scan = await this.scans.enqueue({
      tenantId: principal.tenantId,
      userId: principal.userId,
      projectId,
      assetId: asset.id,
      engine: "orchestrated",
      trigger: "manual",
    });

    return { scanId: scan.id, assetId: asset.id };
  }

  private async createDemoAsset(
    tx: Prisma.TransactionClient,
    opts: {
      principal: AuthenticatedPrincipal;
      projectId: string;
      pack: DemoScanPack;
      assetName: string;
      sources: Record<string, string>;
      now: Date;
    },
  ) {
    const spec = DEMO_PACK_SPECS[opts.pack];
    if (spec.assetType === "contract") {
      const address = checksumAddress(`0x${randomBytes(20).toString("hex")}`);
      return tx.asset.create({
        data: {
          tenantId: opts.principal.tenantId,
          projectId: opts.projectId,
          name: opts.assetName,
          type: "contract",
          config: {
            chainId: 31337,
            address,
            sources: opts.sources,
          } as Prisma.InputJsonValue,
          chainId: 31337,
          address,
          ownershipStatus: "verified",
          ownershipMethod: "demo_flag",
          ownershipVerifiedAt: opts.now,
          createdBy: opts.principal.userId,
          updatedBy: opts.principal.userId,
        },
      });
    }
    return tx.asset.create({
      data: {
        tenantId: opts.principal.tenantId,
        projectId: opts.projectId,
        name: opts.assetName,
        type: "web_app",
        config: {
          baseUrl: "https://demo.omnivigil.local",
          environment: "development",
          sources: opts.sources,
        } as Prisma.InputJsonValue,
        ownershipStatus: "verified",
        ownershipMethod: "demo_flag",
        ownershipVerifiedAt: opts.now,
        createdBy: opts.principal.userId,
        updatedBy: opts.principal.userId,
      },
    });
  }
}
