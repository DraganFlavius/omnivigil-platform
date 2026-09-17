import { Body, Controller, Delete, Get, Param, ParseUUIDPipe, Post } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { createWatchSchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { Roles } from "../../common/roles.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { WatchesService } from "./watches.service";

@ApiTags("watches")
@Controller("watches")
export class WatchesController {
  constructor(private readonly watches: WatchesService) {}

  @Post()
  @Auth("scan:create")
  @Roles("owner", "admin")
  @ApiOperation({ summary: "Put a project or asset on a recurring watch. Worker enqueues scheduled scans." })
  create(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createWatchSchema)) body: unknown,
  ) {
    return this.watches.create(user, body);
  }

  @Get()
  @Auth("project:read")
  @ApiOperation({ summary: "List watches for the current tenant." })
  list(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.watches.list(user);
  }

  @Delete(":id")
  @Auth("scan:create")
  @Roles("owner", "admin")
  @ApiOperation({ summary: "Soft-disable a watch." })
  remove(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.watches.disable(user, id);
  }
}
