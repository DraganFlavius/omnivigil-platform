import { Body, Controller, Delete, Get, Param, ParseUUIDPipe, Patch, Post } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import {
  createTenantSchema,
  updateTenantSchema,
  updateTenantSettingsSchema,
  updateTenantStatusSchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { Roles } from "../../common/roles.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { AuthService } from "../auth/auth.service";
import { TenantsService } from "./tenants.service";

@ApiTags("tenants")
@Controller("tenants")
export class TenantsController {
  constructor(
    private readonly tenants: TenantsService,
    private readonly auth: AuthService,
  ) {}

  @Post()
  @ApiOperation({ summary: "Provision a tenant and owner (same as POST /v1/auth/register)." })
  create(@Body(new ZodPipe(createTenantSchema)) body: unknown) {
    return this.auth.register(body);
  }

  @Get()
  @Auth("tenant:read")
  @ApiOperation({ summary: "List tenants visible to the caller (always the current tenant)." })
  list(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.tenants.list(user);
  }

  @Get(":id")
  @Auth("tenant:read")
  get(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.tenants.get(user, id);
  }

  @Patch(":id/status")
  @Auth("tenant:update")
  @Roles("owner")
  @ApiOperation({ summary: "Owner-only: set tenant status (active | suspended) for day-14 self-offboard." })
  updateStatus(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(updateTenantStatusSchema)) body: unknown,
  ) {
    return this.tenants.updateStatus(user, id, body);
  }

  @Patch(":id/settings")
  @Auth("settings:update")
  @ApiOperation({ summary: "Update tenant retention policy and SSO hooks (OIDC / SAML 2.0)." })
  updateSettings(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(updateTenantSettingsSchema)) body: unknown,
  ) {
    return this.tenants.updateSettings(user, id, body);
  }

  @Patch(":id")
  @Auth("tenant:update")
  update(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(updateTenantSchema)) body: unknown,
  ) {
    return this.tenants.update(user, id, body);
  }

  @Delete(":id")
  @Auth("tenant:delete")
  remove(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.tenants.remove(user, id);
  }
}
