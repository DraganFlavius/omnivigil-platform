import { Body, Controller, Get, Param, ParseUUIDPipe, Post, Query } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { createScanSchema, listScansQuerySchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { Roles } from "../../common/roles.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { ScansService } from "./scans.service";

@ApiTags("scans")
@Controller("scans")
export class ScansController {
  constructor(private readonly scans: ScansService) {}

  @Post()
  @Auth("scan:create")
  @Roles("owner", "admin")
  @ApiOperation({
    summary:
      "Enqueue a scan. Restricted to Owner and Admin. Blockchain and traditional engines run their respective assets; orchestrated runs both in parallel through correlation, AI refinement, attack graphs, and report generation.",
  })
  create(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createScanSchema)) body: unknown,
  ) {
    return this.scans.create(user, body);
  }

  @Get()
  @Auth("scan:read")
  @ApiOperation({ summary: "List scans for the current tenant." })
  list(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Query(new ZodPipe(listScansQuerySchema)) query: unknown,
  ) {
    return this.scans.list(user, query);
  }

  @Get(":id/workflow")
  @Auth("scan:read")
  @ApiOperation({ summary: "Latest orchestrator workflow run for a scan." })
  workflow(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.scans.workflow(user, id);
  }

  @Get(":id")
  @Auth("scan:read")
  @ApiOperation({ summary: "Get scan status." })
  get(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.scans.get(user, id);
  }
}
