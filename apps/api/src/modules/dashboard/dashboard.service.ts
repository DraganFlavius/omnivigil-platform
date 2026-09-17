import { Injectable } from "@nestjs/common";
import { dashboardQuerySchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { toAttackPath, toScan, toWorkflowRun } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";

const EMPTY_SEVERITY = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

@Injectable()
export class DashboardService {
  constructor(private readonly prisma: PrismaService) {}

  async get(principal: AuthenticatedPrincipal, rawQuery: unknown) {
    const query = dashboardQuerySchema.parse(rawQuery);
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const [findings, scans, paths, workflows] = await Promise.all([
        tx.finding.findMany({
          where: {
            tenantId: principal.tenantId,
            ...(query.projectId ? { projectId: query.projectId } : {}),
            ...(query.scanId ? { scanId: query.scanId } : {}),
          },
          select: { severity: true, priorityScore: true, status: true, confidence: true },
        }),
        tx.scan.findMany({
          where: {
            tenantId: principal.tenantId,
            ...(query.projectId ? { projectId: query.projectId } : {}),
            ...(query.scanId ? { id: query.scanId } : {}),
          },
          orderBy: { createdAt: "desc" },
          take: 20,
        }),
        tx.attackPath.findMany({
          where: {
            tenantId: principal.tenantId,
            ...(query.projectId ? { projectId: query.projectId } : {}),
          },
          orderBy: { createdAt: "desc" },
          take: 20,
        }),
        tx.workflowRun.findMany({
          where: {
            tenantId: principal.tenantId,
            ...(query.projectId ? { projectId: query.projectId } : {}),
            ...(query.scanId ? { scanId: query.scanId } : {}),
          },
          orderBy: { createdAt: "desc" },
          take: 12,
        }),
      ]);
      const severity = { ...EMPTY_SEVERITY };
      let p0 = 0;
      let p1 = 0;
      let p2 = 0;
      let confidenceSum = 0;
      for (const finding of findings) {
        severity[finding.severity] += 1;
        confidenceSum += finding.confidence;
        if (finding.priorityScore >= 80) p0 += 1;
        else if (finding.priorityScore >= 50) p1 += 1;
        else p2 += 1;
      }
      const averageConfidence = findings.length ? Math.round(confidenceSum / findings.length) : 0;
      const averageConfidenceScore = findings.length
        ? Math.round((confidenceSum / findings.length / 100) * 1000) / 1000
        : 0;
      return {
        projectId: query.projectId ?? null,
        scanId: query.scanId ?? null,
        findingCount: findings.length,
        openCount: findings.filter((f) => f.status === "open" || f.status === "confirmed").length,
        severity,
        averageConfidence,
        averageConfidenceScore,
        priorityBuckets: { urgent: p0, scheduled: p1, backlog: p2 },
        scans: scans.map(toScan),
        attackPaths: paths.map(toAttackPath),
        timeline: workflows.map(toWorkflowRun),
        ethicalConstraints: {
          reportToOwnerOnly: true,
          generateExploits: false,
          executeExploits: false,
        },
      };
    });
  }
}
