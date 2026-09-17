import { Injectable } from "@nestjs/common";
import {
  AppError,
  findingFeedbackSchema,
  listFindingsQuerySchema,
  type AttackPathEdge,
  type AuthenticatedPrincipal,
  type Finding,
  type FindingFeedback,
} from "@omnivigil/core";
import { ingestFeedback } from "@omnivigil/feedback";
import type { Prisma } from "@prisma/client";
import { toFinding } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";
import { buildFindingWhere } from "./finding-query";

export interface FindingPage {
  items: Finding[];
  page: number;
  pageSize: number;
  total: number;
}

@Injectable()
export class FindingsService {
  constructor(private readonly prisma: PrismaService) {}

  async list(principal: AuthenticatedPrincipal, rawQuery: unknown): Promise<FindingPage> {
    const query = listFindingsQuerySchema.parse(rawQuery);
    const where = buildFindingWhere(principal.tenantId, query);
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const [total, rows] = await Promise.all([
        tx.finding.count({ where }),
        tx.finding.findMany({
          where,
          include: { asset: { select: { id: true, name: true, type: true } } },
          orderBy: [{ priorityScore: "desc" }, { severity: "asc" }, { createdAt: "desc" }],
          skip: (query.page - 1) * query.pageSize,
          take: query.pageSize,
        }),
      ]);
      return {
        items: rows.map((row) => toFinding(row)),
        page: query.page,
        pageSize: query.pageSize,
        total,
      };
    });
  }

  async get(principal: AuthenticatedPrincipal, id: string): Promise<Finding> {
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const row = await tx.finding.findFirst({
        where: { id, tenantId: principal.tenantId },
        include: { asset: { select: { id: true, name: true, type: true } } },
      });
      if (!row) {
        throw new AppError("not_found", "finding not found");
      }
      const paths = await tx.attackPath.findMany({
        where: { tenantId: principal.tenantId, projectId: row.projectId },
        take: 50,
      });
      const fromPaths = paths
        .filter((path) => path.findingIds.includes(row.id))
        .flatMap((path) => (Array.isArray(path.edges) ? (path.edges as unknown as AttackPathEdge[]) : []));
      return toFinding(row, { attackPathEdges: fromPaths });
    });
  }

  async feedback(principal: AuthenticatedPrincipal, id: string, raw: unknown): Promise<Finding> {
    const body = findingFeedbackSchema.parse(raw);
    return this.prisma.withTenant(principal.tenantId, async (tx) => {
      const row = await tx.finding.findFirst({
        where: { id, tenantId: principal.tenantId },
        include: { asset: { select: { type: true } } },
      });
      if (!row) throw new AppError("not_found", "finding not found");
      const evidence = row.evidence as Record<string, unknown>;
      const detectorId = typeof evidence.detectorId === "string" ? evidence.detectorId : row.id;
      const location = row.location as { kind?: string };
      const ingested = ingestFeedback({
        findingId: row.id,
        detectorId,
        assetType: row.asset.type,
        severity: row.severity,
        confidence: row.confidence,
        falsePositiveProbability: row.falsePositiveProbability,
        status: row.status,
        cweIds: row.cweIds,
        locationKind: location.kind === "contract" ? "contract" : "source",
        decision: body.decision,
        note: body.note,
      });
      const updated = await tx.finding.update({
        where: { id: row.id },
        data: {
          status: ingested.nextStatus,
          confidence: ingested.confidence,
          falsePositiveProbability: ingested.falsePositiveProbability,
          updatedBy: principal.userId,
        },
      });
      await tx.findingFeedback.create({
        data: {
          tenantId: principal.tenantId,
          findingId: row.id,
          actorUserId: principal.userId,
          decision: body.decision,
          note: body.note ?? null,
          previousStatus: row.status,
          previousConfidence: row.confidence,
          previousFalsePositiveProbability: row.falsePositiveProbability,
          trainingExample: ingested.example as unknown as Prisma.InputJsonValue,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "finding.feedback",
          entityType: "finding",
          entityId: row.id,
          metadata: { decision: body.decision, nextStatus: ingested.nextStatus },
        },
      });
      return toFinding(updated);
    });
  }

  async listFeedback(principal: AuthenticatedPrincipal, id: string): Promise<FindingFeedback[]> {
    await this.get(principal, id);
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.findingFeedback.findMany({
        where: { findingId: id, tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
        take: 50,
      }),
    );
    return rows.map((row) => ({
      id: row.id,
      tenantId: row.tenantId,
      findingId: row.findingId,
      actorUserId: row.actorUserId,
      decision: row.decision as FindingFeedback["decision"],
      note: row.note,
      previousStatus: row.previousStatus,
      previousConfidence: row.previousConfidence,
      previousFalsePositiveProbability: row.previousFalsePositiveProbability,
      createdAt: row.createdAt,
    }));
  }
}
