import { applyDecorators, UseGuards } from "@nestjs/common";
import { ApiBearerAuth, ApiSecurity } from "@nestjs/swagger";
import type { Permission } from "@omnivigil/core";
import { AuthGuard } from "./auth.guard";
import { PermissionsGuard } from "./permissions.guard";
import { RequirePermission } from "./require-permission.decorator";

export function Auth(permission: Permission) {
  return applyDecorators(
    RequirePermission(permission),
    UseGuards(AuthGuard, PermissionsGuard),
    ApiBearerAuth("bearer"),
    ApiSecurity("apiKey"),
  );
}
