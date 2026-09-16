import { Injectable } from "@nestjs/common";
import {
  AppError,
  createEvidencePackSchema,
  listEvidencePacksQuerySchema,
  type AuthenticatedPrincipal,
  type EvidencePack,
} from "@omnivigil/core";
import { buildEvidencePack } from "@omnivigil/compliance";
import { toActionableFinding, pathsFrom } from "../reports/report-compile";
import { toFinding } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";
import { ConfigService } from "@nestjs/config";
import type { Env } from "../../config/env";

@Injectable()
export class EvidencePacksService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async create(principal: AuthenticatedPrincipal, raw: unknown): Promise<EvidencePack> {
    const data = createEvidencePackSchema.parse(raw);
    const hmacKey =
      this.config.get("OMNIVIGIL_EVIDENCE_HMAC_KEY", { infer: true }) ??
      this.config.get("OMNIVIGIL_JWT_SECRET", { infer: true });
    if (!hmacKey) {
      throw new AppError("internal", "evidence HMAC key is not configured", undefined, false);
    }
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const project = await tx.project.findFirst({
        where: { id: data.projectId, tenantId: principal.tenantId, deletedAt: null },
        include: { tenant: true },
      });
      if (!project) throw new AppError("not_found", "project not found");
      const findingRows = await tx.finding.findMany({
        where: {
          tenantId: principal.tenantId,
          projectId: data.projectId,
          ...(data.scanId ? { scanId: data.scanId } : {}),
        },
        include: { asset: true },
        take: 500,
      });
      const pathRows = await tx.attackPath.findMany({
        where: { tenantId: principal.tenantId, projectId: data.projectId },
        take: 100,
      });
      const auditRows = await tx.auditEvent.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
        take: 200,
      });
      const findings = findingRows.map((row) =>
        toActionableFinding(toFinding(row), row.asset.name, row.asset.type),
      );
      const pack = buildEvidencePack({
        tenantName: project.tenant.name,
        projectName: project.name,
        generatedAt: new Date(),
        findings,
        attackPaths: pathsFrom(pathRows),
        auditLog: auditRows.map((e) => ({
          action: e.action,
          entityType: e.entityType,
          createdAt: e.createdAt.toISOString(),
          metadata: (e.metadata as Record<string, unknown>) ?? {},
        })),
        frameworks: data.frameworks,
        hmacKey,
      });
      const zipBytes = Uint8Array.from(pack.zip);
      const row = await tx.evidencePack.create({
        data: {
          tenantId: principal.tenantId,
          projectId: data.projectId,
          scanId: data.scanId ?? null,
          title: (data.title ?? `Evidence pack — ${project.name}`).slice(0, 240),
          frameworks: data.frameworks ?? ["soc2", "iso27001", "asvs", "mica"],
          sha256: pack.sha256,
          hmacSha256: pack.hmacSha256,
          body: zipBytes,
          byteLength: zipBytes.byteLength,
          createdBy: principal.userId,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "evidence.export",
          entityType: "evidence_pack",
          entityId: row.id,
          metadata: { sha256: pack.sha256, bytes: pack.zip.length },
        },
      });
      return toPack(row);
    });
  }

  async list(principal: AuthenticatedPrincipal, rawQuery: unknown) {
    const query = listEvidencePacksQuerySchema.parse(rawQuery);
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const where = {
        tenantId: principal.tenantId,
        ...(query.projectId ? { projectId: query.projectId } : {}),
      };
      const [total, rows] = await Promise.all([
        tx.evidencePack.count({ where }),
        tx.evidencePack.findMany({
          where,
          orderBy: { createdAt: "desc" },
          skip: (query.page - 1) * query.pageSize,
          take: query.pageSize,
          select: {
            id: true,
            tenantId: true,
            projectId: true,
            scanId: true,
            title: true,
            frameworks: true,
            sha256: true,
            hmacSha256: true,
            byteLength: true,
            createdAt: true,
            createdBy: true,
          },
        }),
      ]);
      return { items: rows.map(toPack), page: query.page, pageSize: query.pageSize, total };
    });
  }

  async download(principal: AuthenticatedPrincipal, id: string) {
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.evidencePack.findFirst({ where: { id, tenantId: principal.tenantId } }),
    );
    if (!row) throw new AppError("not_found", "evidence pack not found");
    return {
      filename: `omnivigil-evidence-${row.id.slice(0, 8)}.zip`,
      bytes: Buffer.from(row.body),
      sha256: row.sha256,
    };
  }
}

function toPack(row: {
  id: string;
  tenantId: string;
  projectId: string;
  scanId: string | null;
  title: string;
  frameworks: string[];
  sha256: string;
  hmacSha256: string;
  byteLength: number;
  createdAt: Date;
  createdBy: string | null;
}): EvidencePack {
  return {
    id: row.id,
    tenantId: row.tenantId,
    projectId: row.projectId,
    scanId: row.scanId,
    title: row.title,
    frameworks: row.frameworks as EvidencePack["frameworks"],
    sha256: row.sha256,
    hmacSha256: row.hmacSha256,
    byteLength: row.byteLength,
    createdAt: row.createdAt,
    createdBy: row.createdBy,
  };
}
