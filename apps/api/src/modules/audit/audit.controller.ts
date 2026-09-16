import { Controller, Get, Query } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { listAuditQuerySchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { toAuditEvent } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";

@ApiTags("audit")
@Controller("audit")
export class AuditController {
  constructor(private readonly prisma: PrismaService) {}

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
