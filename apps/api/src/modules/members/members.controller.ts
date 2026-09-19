import { Controller, Delete, Get, Param, ParseUUIDPipe, Post, Body, HttpCode } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { inviteMemberSchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { Roles } from "../../common/roles.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { MembersService } from "./members.service";

@ApiTags("members")
@Controller("members")
export class MembersController {
  constructor(private readonly members: MembersService) {}

  @Get()
  @Auth("tenant:read")
  @ApiOperation({ summary: "List tenant members (email, role, status)." })
  list(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.members.list(user);
  }

  @Post("invite")
  @HttpCode(201)
  @Auth("tenant:update")
  @Roles("owner", "admin")
  @ApiOperation({ summary: "Invite admin|analyst|viewer. New users get inviteToken once (no email)." })
  invite(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(inviteMemberSchema)) body: unknown,
  ) {
    return this.members.invite(user, body);
  }

  @Delete(":userId")
  @Auth("tenant:update")
  @Roles("owner", "admin")
  @ApiOperation({ summary: "Remove a membership. Cannot remove the last owner (409)." })
  remove(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("userId", new ParseUUIDPipe({ version: "4" })) userId: string,
  ) {
    return this.members.remove(user, userId);
  }
}
