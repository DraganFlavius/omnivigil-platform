import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  AppError,
  importGithubSchema,
  scanSourcesSchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";
import { ScansService } from "../scans/scans.service";
import { enforcePilotScanQuota } from "../tenants/pilot-quota";
import { assertTenantCanScan } from "../tenants/tenant-active";
import {
  assertRepoOnAllowlist,
  cloneAllowlistedRepo,
  collectDashboardSources,
  parseAllowlistedRepo,
  removeCloneTree,
} from "./github-import";

@Injectable()
export class GithubImportService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly scans: ScansService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async importDashboard(
    principal: AuthenticatedPrincipal,
    projectId: string,
    assetId: string,
    rawBody: unknown,
  ): Promise<{ scanId: string; fileCount: number; status: string }> {
    const allowlist = (this.config.get("OMNIVIGIL_SOURCE_REPO_ALLOWLIST") ?? "").trim();
    if (!allowlist) {
      throw new AppError("not_found", "source import is not configured");
    }
    const body = importGithubSchema.parse(rawBody ?? {});
    if (body.url) {
      assertRepoOnAllowlist(body.url, allowlist);
    }
    // Allowlist is operator-controlled (OMNIVIGIL_SOURCE_REPO_ALLOWLIST), not tenant-controlled.
    const spec = parseAllowlistedRepo(allowlist);
    const ref = body.ref ?? "main";

    const asset = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const tenant = await tx.tenant.findFirst({
        where: { id: principal.tenantId, deletedAt: null },
        select: { status: true, suspendedAt: true, deletedAt: true },
      });
      assertTenantCanScan(tenant);
      await enforcePilotScanQuota(tx, principal.tenantId);
      return tx.asset.findFirst({
        where: {
          id: assetId,
          projectId,
          tenantId: principal.tenantId,
          deletedAt: null,
        },
      });
    });
    if (!asset) {
      throw new AppError("not_found", "asset not found");
    }
    if (asset.type !== "web_app") {
      throw new AppError("validation_error", "import-github is only valid for web_app assets");
    }

    let cloneRoot: string | null = null;
    try {
      cloneRoot = await cloneAllowlistedRepo(allowlist, ref);
      const files = collectDashboardSources(cloneRoot);
      if (files.length === 0) {
        throw new AppError("unprocessable", "no dashboard source files matched the allowlist", {
          scanErrorCode: "scan_no_sources",
        });
      }
      const sources = scanSourcesSchema.parse(files);
      const prior = (asset.config ?? {}) as Record<string, unknown>;
      const now = new Date();
      await this.prisma.withTenant(principal.tenantId, (tx) =>
        tx.asset.update({
          where: { id: asset.id },
          data: {
            config: { ...prior, sources, repo: spec.cloneUrl } as object,
            ownershipStatus: "verified",
            ownershipMethod: "github_admin",
            ownershipVerifiedAt: now,
            ownershipRepo: `${spec.host}/${spec.owner}/${spec.name}`,
            updatedBy: principal.userId,
          },
        }),
      );
      const scan = await this.scans.enqueue({
        tenantId: principal.tenantId,
        userId: principal.userId,
        projectId,
        assetId: asset.id,
        engine: "orchestrated",
        trigger: "manual",
      });
      return { scanId: scan.id, fileCount: Object.keys(sources).length, status: scan.status };
    } finally {
      if (cloneRoot) removeCloneTree(cloneRoot);
    }
  }
}
