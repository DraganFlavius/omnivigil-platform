import { createHash } from "node:crypto";
import { Injectable } from "@nestjs/common";
import {
  AppError,
  AUDIT_EXPORT_PAGE_SIZE,
  canonicalJson,
  exportAuditQuerySchema,
  resolveAuditExportWindow,
  sanitizeAuditMetadata,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import { toAuditEvent } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";

export interface AuditExportPage {
  items: ReturnType<typeof toExportItem>[];
  nextCursor: string | null;
  from: string;
  to: string;
  tenantId: string;
  exportedAt: string;
  sha256: string;
}

@Injectable()
export class AuditService {
  constructor(private readonly prisma: PrismaService) {}

  async export(principal: AuthenticatedPrincipal, rawQuery: unknown): Promise<AuditExportPage> {
    const query = exportAuditQuerySchema.parse(rawQuery ?? {});
    const { from, to } = resolveAuditExportWindow(query.from, query.to);
    const cursor = query.cursor ? decodeCursor(query.cursor) : null;
    const exportedAt = new Date();
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.auditEvent.findMany({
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
      }),
    );
    const hasMore = rows.length > AUDIT_EXPORT_PAGE_SIZE;
    const page = hasMore ? rows.slice(0, AUDIT_EXPORT_PAGE_SIZE) : rows;
    const items = page.map(toExportItem);
    const last = page[page.length - 1];
    return {
      items,
      nextCursor: hasMore && last ? encodeCursor(last.createdAt, last.id) : null,
      from: from.toISOString(),
      to: to.toISOString(),
      tenantId: principal.tenantId,
      exportedAt: exportedAt.toISOString(),
      sha256: createHash("sha256").update(canonicalJson(items), "utf8").digest("hex"),
    };
  }
}

function toExportItem(row: Parameters<typeof toAuditEvent>[0]) {
  const mapped = toAuditEvent(row);
  return {
    id: mapped.id,
    tenantId: mapped.tenantId,
    actorUserId: mapped.actorUserId,
    action: mapped.action,
    entityType: mapped.entityType,
    entityId: mapped.entityId,
    metadata: sanitizeAuditMetadata(mapped.metadata),
    createdAt: mapped.createdAt.toISOString(),
  };
}

function encodeCursor(createdAt: Date, id: string): string {
  return Buffer.from(JSON.stringify({ t: createdAt.toISOString(), id }), "utf8").toString("base64url");
}

function decodeCursor(cursor: string): { createdAt: Date; id: string } {
  try {
    const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as { t?: unknown; id?: unknown };
    if (typeof parsed.t !== "string" || typeof parsed.id !== "string") {
      throw new Error("shape");
    }
    const createdAt = new Date(parsed.t);
    if (!Number.isFinite(createdAt.getTime())) throw new Error("date");
    return { createdAt, id: parsed.id };
  } catch {
    throw new AppError("validation_error", "invalid audit export cursor");
  }
}
