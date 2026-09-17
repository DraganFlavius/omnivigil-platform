import { Controller, Get, Header, Query } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { exportAuditQuerySchema, listAuditQuerySchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { toAuditEvent } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";
import { AuditService } from "./audit.service";

@ApiTags("audit")
@Controller("audit")
export class AuditController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  @Get("export")
  @Auth("audit:read")
  @Header("content-type", "application/json")
  @Header("content-disposition", 'attachment; filename="omnivigil-audit-export.json"')
  @ApiOperation({ summary: "Export a time-bounded JSON page of the tenant audit trail for an auditor." })
  export(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Query(new ZodPipe(exportAuditQuerySchema)) query: unknown,
  ) {
    return this.audit.export(user, query);
  }

  @Get()
  @Auth("audit:read")
  @ApiOperation({ summary: "List append-only audit events for the current tenant." })
  async list(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Query(new ZodPipe(listAuditQuerySchema)) query: unknown,
  ) {
    const parsed = listAuditQuerySchema.parse(query);
    return this.prisma.withTenant(user.tenantId, async (tx) => {
      const where = {
        tenantId: user.tenantId,
        ...(parsed.action ? { action: parsed.action } : {}),
        ...(parsed.entityType ? { entityType: parsed.entityType } : {}),
      };
      const [total, rows] = await Promise.all([
        tx.auditEvent.count({ where }),
        tx.auditEvent.findMany({
          where,
          orderBy: { createdAt: "desc" },
          skip: (parsed.page - 1) * parsed.pageSize,
          take: parsed.pageSize,
        }),
      ]);
      return {
        items: rows.map(toAuditEvent),
        page: parsed.page,
        pageSize: parsed.pageSize,
        total,
      };
    });
  }
}
