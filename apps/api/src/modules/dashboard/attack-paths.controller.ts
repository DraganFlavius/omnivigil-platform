import { Controller, Get, Query } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { dashboardQuerySchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { toAttackPath } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";

@ApiTags("attack-paths")
@Controller("attack-paths")
export class AttackPathsController {
  constructor(private readonly prisma: PrismaService) {}

  @Get()
  @Auth("finding:read")
  @ApiOperation({ summary: "List directed attack-path narratives for the tenant (descriptive only)." })
  async list(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Query(new ZodPipe(dashboardQuerySchema)) query: unknown,
  ) {
    const parsed = dashboardQuerySchema.parse(query);
    return this.prisma.withTenant(user.tenantId, async (tx) => {
      const rows = await tx.attackPath.findMany({
        where: {
          tenantId: user.tenantId,
          ...(parsed.projectId ? { projectId: parsed.projectId } : {}),
        },
        orderBy: { createdAt: "desc" },
        take: 50,
      });
      return rows.map(toAttackPath);
    });
  }
}
