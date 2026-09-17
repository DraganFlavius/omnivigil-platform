import { applyDecorators, UseGuards } from "@nestjs/common";
import { ApiBearerAuth, ApiSecurity } from "@nestjs/swagger";
import { rolesForPermission, type Permission } from "@omnivigil/core";
import { AuthGuard } from "./auth.guard";
import { PermissionsGuard } from "./permissions.guard";
import { RequirePermission } from "./require-permission.decorator";
import { Roles } from "./roles.decorator";
import { RolesGuard } from "./roles.guard";

export function Auth(permission: Permission) {
  return applyDecorators(
    RequirePermission(permission),
    Roles(...rolesForPermission(permission)),
    UseGuards(AuthGuard, PermissionsGuard, RolesGuard),
    ApiBearerAuth("bearer"),
    ApiSecurity("apiKey"),
  );
}
