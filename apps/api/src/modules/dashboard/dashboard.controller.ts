import { Controller, Get, Query } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { dashboardQuerySchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { DashboardService } from "./dashboard.service";

@ApiTags("dashboard")
@Controller("dashboard")
export class DashboardController {
  constructor(private readonly dashboard: DashboardService) {}

  @Get()
  @Auth("finding:read")
  @ApiOperation({
    summary: "Tenant dashboard: severity distribution, priority buckets, attack paths, and workflow timeline.",
  })
  get(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Query(new ZodPipe(dashboardQuerySchema)) query: unknown,
  ) {
    return this.dashboard.get(user, query);
  }
}
