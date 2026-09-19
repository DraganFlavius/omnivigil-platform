import { Injectable } from "@nestjs/common";
import {
  AUDIT_EXPORT_MAX_DAYS,
  AUDIT_EXPORT_PAGE_SIZE,
  AppError,
  resolveAuditExportWindow,
  sanitizeAuditMetadata,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import { toTenant } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";
import { assertTenantAccessible, exportGraceExpiresAt } from "./tenant-active";
import {
  TENANT_EXPORT_FINDING_CAP,
  assertExportPayloadSize,
  checksumAuditPage,
  exportFindingRow,
  sanitizeAssetConfigForExport,
} from "./tenant-export";

export interface TenantExportPayload {
  tenant: ReturnType<typeof toTenant>;
  projects: Array<{
    id: string;
    name: string;
    description: string | null;
    status: string;
    createdAt: string;
  }>;
  assets: Array<{
    id: string;
    projectId: string;
    name: string;
    type: string;
    chainId: number | null;
    address: string | null;
    ownershipStatus: string;
    config: Record<string, unknown>;
  }>;
  findings: Array<Record<string, unknown>>;
  audit: {
    from: string;
    to: string;
    pages: Array<{ sha256: string; itemCount: number; page: number }>;
  };
  exportedAt: string;
  findingCount: number;
  findingCapped: boolean;
  exportExpiresAt: string | null;
}

@Injectable()
export class TenantExportService {
  constructor(private readonly prisma: PrismaService) {}

  async export(principal: AuthenticatedPrincipal): Promise<TenantExportPayload> {
    if (principal.role !== "owner") {
      throw new AppError("forbidden", "only the tenant owner can export");
    }
    const tenantRow = await this.prisma.tenant.findFirst({
      where: { id: principal.tenantId, deletedAt: null },
    });
    assertTenantAccessible(tenantRow);

    const exportedAt = new Date();
    const { from, to } = resolveAuditExportWindow(
      new Date(exportedAt.getTime() - AUDIT_EXPORT_MAX_DAYS * 86_400_000).toISOString(),
      exportedAt.toISOString(),
      exportedAt,
    );

    const [projects, assets, findings, auditPages] = await this.prisma.withTenant(
      principal.tenantId,
      async (tx) => {
        const projectRows = await tx.project.findMany({
          where: { tenantId: principal.tenantId, deletedAt: null },
          orderBy: { createdAt: "asc" },
        });
        const assetRows = await tx.asset.findMany({
          where: { tenantId: principal.tenantId, deletedAt: null },
          orderBy: { createdAt: "asc" },
        });
        const findingRows = await tx.finding.findMany({
          where: { tenantId: principal.tenantId },
          orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          take: TENANT_EXPORT_FINDING_CAP,
          select: {
            id: true,
            fingerprint: true,
            detectorId: true,
            detectorVersion: true,
            status: true,
            severity: true,
            title: true,
            location: true,
          },
        });
        const pages: Array<{ sha256: string; itemCount: number; page: number }> = [];
        let cursor: { createdAt: Date; id: string } | null = null;
        let pageNum = 0;
        for (;;) {
          pageNum += 1;
          const rows: Array<{
            id: string;
            tenantId: string;
            actorUserId: string | null;
            action: string;
            entityType: string;
            entityId: string | null;
            metadata: unknown;
            createdAt: Date;
          }> = await tx.auditEvent.findMany({
            where: {
              tenantId: principal.tenantId,
              createdAt: { gte: from, lte: to },
              ...(cursor
                ? {
                    OR: [
                      { createdAt: { lt: cursor.createdAt } },
                      { createdAt: cursor.createdAt, id: { lt: cursor.id } },
                    ],
                  }
                : {}),
            },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
            take: AUDIT_EXPORT_PAGE_SIZE + 1,
          });
          const hasMore = rows.length > AUDIT_EXPORT_PAGE_SIZE;
          const slice = hasMore ? rows.slice(0, AUDIT_EXPORT_PAGE_SIZE) : rows;
          const items = slice.map((row) => ({
            id: row.id,
            tenantId: row.tenantId,
            actorUserId: row.actorUserId,
            action: row.action,
            entityType: row.entityType,
            entityId: row.entityId,
            metadata: sanitizeAuditMetadata((row.metadata as Record<string, unknown>) ?? {}),
            createdAt: row.createdAt.toISOString(),
          }));
          pages.push({
            sha256: checksumAuditPage(items),
            itemCount: items.length,
            page: pageNum,
          });
          if (!hasMore || slice.length === 0) break;
          const last = slice[slice.length - 1]!;
          cursor = { createdAt: last.createdAt, id: last.id };
          if (pageNum >= 50) break;
        }
        return [projectRows, assetRows, findingRows, pages] as const;
      },
    );

    const payload: TenantExportPayload = {
      tenant: toTenant(tenantRow!),
      projects: projects.map((row) => ({
        id: row.id,
        name: row.name,
        description: row.description,
        status: row.status,
        createdAt: row.createdAt.toISOString(),
      })),
      assets: assets.map((row) => ({
        id: row.id,
        projectId: row.projectId,
        name: row.name,
        type: row.type,
        chainId: row.chainId,
        address: row.address,
        ownershipStatus: row.ownershipStatus,
        config: sanitizeAssetConfigForExport(row.config),
      })),
      findings: findings.map((row) => exportFindingRow(row)),
      audit: {
        from: from.toISOString(),
        to: to.toISOString(),
        pages: auditPages,
      },
      exportedAt: exportedAt.toISOString(),
      findingCount: findings.length,
      findingCapped: findings.length >= TENANT_EXPORT_FINDING_CAP,
      exportExpiresAt:
        tenantRow!.status === "suspended" && tenantRow!.suspendedAt
          ? exportGraceExpiresAt(tenantRow!.suspendedAt).toISOString()
          : null,
    };
    assertExportPayloadSize(payload);
    return payload;
  }
}
