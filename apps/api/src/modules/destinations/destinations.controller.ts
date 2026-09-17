import { Body, Controller, Delete, Get, Param, ParseUUIDPipe, Post } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { createDestinationSchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { DestinationsService } from "./destinations.service";

@ApiTags("destinations")
@Controller("destinations")
export class DestinationsController {
  constructor(private readonly destinations: DestinationsService) {}

  @Post()
  @Auth("webhook:manage")
  @ApiOperation({
    summary: "Register an owner webhook destination. Raw secret is returned once. email_disabled until Prompt 15+.",
  })
  create(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createDestinationSchema)) body: unknown,
  ) {
    return this.destinations.create(user, body);
  }

  @Get()
  @Auth("webhook:manage")
  @ApiOperation({ summary: "List destinations for the current tenant. Secrets are never returned." })
  list(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.destinations.list(user);
  }

  @Delete(":id")
  @Auth("webhook:manage")
  @ApiOperation({ summary: "Soft-disable a destination." })
  remove(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.destinations.disable(user, id);
  }
}
