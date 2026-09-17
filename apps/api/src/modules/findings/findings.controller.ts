import { Body, Controller, Get, Param, ParseUUIDPipe, Patch, Query } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import {
  findingFeedbackSchema,
  listFindingsQuerySchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { Roles } from "../../common/roles.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { FindingsService } from "./findings.service";

@ApiTags("findings")
@Controller("findings")
export class FindingsController {
  constructor(private readonly findings: FindingsService) {}

  @Get()
  @Auth("finding:read")
  @Roles("owner", "admin", "analyst", "viewer")
  @ApiOperation({
    summary: "List findings for the current tenant, ranked by priority score.",
  })
  list(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Query(new ZodPipe(listFindingsQuerySchema)) query: unknown,
  ) {
    return this.findings.list(user, query);
  }

  @Patch(":id/feedback")
  @Auth("finding:update")
  @Roles("owner", "admin", "analyst")
  @ApiOperation({
    summary: "Record Confirm, Mark as False Positive, or Mitigated. Feeds the ML retraining dataset.",
  })
  feedback(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(findingFeedbackSchema)) body: unknown,
  ) {
    return this.findings.feedback(user, id, body);
  }

  @Get(":id/feedback")
  @Auth("finding:read")
  @Roles("owner", "admin", "analyst", "viewer")
  @ApiOperation({ summary: "List triage feedback for a finding." })
  listFeedback(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.findings.listFeedback(user, id);
  }

  @Get(":id")
  @Auth("finding:read")
  @Roles("owner", "admin", "analyst", "viewer")
  @ApiOperation({ summary: "Get a finding including owner action, patch sketch, priority, and compliance mappings." })
  get(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.findings.get(user, id);
  }
}
