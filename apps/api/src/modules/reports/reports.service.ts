import { Injectable } from "@nestjs/common";
import {
  AppError,
  createReportSchema,
  listReportsQuerySchema,
  type AuthenticatedPrincipal,
  type Report,
  type ReportFormat,
} from "@omnivigil/core";
import { toFinding, toReport } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";
import {
  buildReportInput,
  contentTypeFor,
  pathsFrom,
  renderOwnerReport,
  storedReportFormat,
  toActionableFinding,
} from "./report-compile";

export interface ReportPage {
  items: Report[];
  page: number;
  pageSize?: number;
  total: number;
}

@Injectable()
export class ReportsService {
  constructor(private readonly prisma: PrismaService) {}

  async list(principal: AuthenticatedPrincipal, rawQuery: unknown): Promise<ReportPage> {
    const query = listReportsQuerySchema.parse(rawQuery);
    const format = query.format ? storedReportFormat(query.format) : undefined;
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const where = {
        tenantId: principal.tenantId,
        deletedAt: null,
        ...(query.projectId ? { projectId: query.projectId } : {}),
        ...(query.scanId ? { scanId: query.scanId } : {}),
        ...(format ? { format } : {}),
      };
      const [total, rows] = await Promise.all([
        tx.report.count({ where }),
        tx.report.findMany({
          where,
          orderBy: { createdAt: "desc" },
          take: 100,
        }),
      ]);
      return { items: rows.map(toReport), page: 1, total };
    });
  }

  async get(principal: AuthenticatedPrincipal, id: string): Promise<Report> {
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.report.findFirst({ where: { id, tenantId: principal.tenantId, deletedAt: null } }),
    );
    if (!row) throw new AppError("not_found", "report not found");
    return toReport(row);
  }

  async create(principal: AuthenticatedPrincipal, input: unknown): Promise<Report> {
    const data = createReportSchema.parse(input);
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const project = await tx.project.findFirst({
        where: { id: data.projectId, tenantId: principal.tenantId, deletedAt: null },
        include: { tenant: true },
      });
      if (!project) throw new AppError("not_found", "project not found");
      if (data.scanId) {
        const scan = await tx.scan.findFirst({
          where: { id: data.scanId, projectId: data.projectId, tenantId: principal.tenantId },
        });
        if (!scan) throw new AppError("not_found", "scan not found");
      }
      const findingRows = await tx.finding.findMany({
        where: {
          tenantId: principal.tenantId,
          projectId: data.projectId,
          ...(data.scanId ? { scanId: data.scanId } : {}),
        },
        include: { asset: true },
        orderBy: { priorityScore: "desc" },
        take: 500,
      });
      const pathRows = await tx.attackPath.findMany({
        where: { tenantId: principal.tenantId, projectId: data.projectId },
        orderBy: { createdAt: "desc" },
        take: 50,
      });
      const workflow = data.scanId
        ? await tx.workflowRun.findFirst({
            where: { tenantId: principal.tenantId, scanId: data.scanId },
            orderBy: { createdAt: "desc" },
          })
        : null;
      const findings = findingRows.map((row) => {
        const finding = toFinding(row);
        const env =
          row.asset.type === "web_app" &&
          row.asset.config &&
          typeof row.asset.config === "object" &&
          "environment" in (row.asset.config as object)
            ? (row.asset.config as { environment?: "production" | "staging" | "development" }).environment
            : undefined;
        return toActionableFinding(finding, row.asset.name, row.asset.type, env);
      });
      const stages = (workflow?.stages ?? {}) as Record<string, { status?: string; durationMs?: number; detail?: string }>;
      const rendered = renderOwnerReport(
        buildReportInput({
          title: data.title ?? `OmniVigil assessment — ${project.name}`,
          tenantName: project.tenant.name,
          projectName: project.name,
          tenantId: principal.tenantId,
          projectId: data.projectId,
          scanId: data.scanId,
          findings,
          attackPaths: pathsFrom(pathRows),
          timeline: Object.entries(stages).map(([stage, report]) => ({
            stage,
            status: report.status ?? "completed",
            durationMs: report.durationMs ?? 0,
            detail: report.detail,
          })),
        }),
        data.format,
      );
      const row = await tx.report.create({
        data: {
          tenantId: principal.tenantId,
          projectId: data.projectId,
          scanId: data.scanId ?? null,
          title: rendered.title.slice(0, 240),
          summary: rendered.summary,
          status: "final",
          format: storedReportFormat(data.format),
          body: rendered.body,
          createdBy: principal.userId,
          updatedBy: principal.userId,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "report.create",
          entityType: "report",
          entityId: row.id,
          metadata: { format: data.format, findings: findings.length },
        },
      });
      return toReport(row);
    });
  }

  async download(
    principal: AuthenticatedPrincipal,
    id: string,
  ): Promise<{ report: Report; contentType: string; filename: string; bytes: Buffer }> {
    const report = await this.get(principal, id);
    if (!report.body) {
      throw new AppError("not_found", "report body is empty");
    }
    await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "report.export",
          entityType: "report",
          entityId: report.id,
          metadata: { format: report.format },
        },
      }),
    );
    const bytes =
      report.format === "pdf" ? Buffer.from(report.body, "base64") : Buffer.from(report.body, "utf8");
    return {
      report,
      contentType: contentTypeFor(report.format as ReportFormat),
      filename: `${slug(report.title)}.${extension(report.format)}`,
      bytes,
    };
  }
}

function extension(format: string): string {
  if (format === "markdown") return "md";
  if (format === "sarif") return "sarif.json";
  if (format === "evidence_json") return "json";
  return format;
}

function slug(title: string): string {
  return title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 60) || "omnivigil-report";
}
