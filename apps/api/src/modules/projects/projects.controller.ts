import { Body, Controller, Delete, Get, HttpCode, Param, ParseUUIDPipe, Patch, Post } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import {
  createProjectSchema,
  demoScanBodySchema,
  updateProjectSchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { Roles } from "../../common/roles.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { DemoScanService } from "./demo-scan.service";
import { ProjectsService } from "./projects.service";

@ApiTags("projects")
@Controller("projects")
export class ProjectsController {
  constructor(
    private readonly projects: ProjectsService,
    private readonly demoScans: DemoScanService,
  ) {}

  @Post()
  @Auth("project:create")
  @ApiOperation({ summary: "Create a project in the current tenant." })
  create(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createProjectSchema)) body: unknown,
  ) {
    return this.projects.create(user, body);
  }

  @Get()
  @Auth("project:read")
  list(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.projects.list(user);
  }

  @Get(":id")
  @Auth("project:read")
  get(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.projects.get(user, id);
  }

  @Post(":id/demo-scan")
  @HttpCode(201)
  @Auth("scan:create")
  @Roles("owner", "admin")
  @ApiOperation({
    summary:
      "Enqueue an orchestrated demo scan from a frozen corpus fixture. Requires OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS.",
  })
  demoScan(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(demoScanBodySchema)) body: unknown,
  ) {
    return this.demoScans.run(user, id, body);
  }

  @Patch(":id")
  @Auth("project:update")
  update(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(updateProjectSchema)) body: unknown,
  ) {
    return this.projects.update(user, id, body);
  }

  @Delete(":id")
  @Auth("project:delete")
  remove(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.projects.remove(user, id);
  }
}
