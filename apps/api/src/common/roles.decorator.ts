import { SetMetadata } from "@nestjs/common";
import type { UserRole } from "@omnivigil/core";

export const ROLES_KEY = "omnivigil:roles";

/** Explicit role allow-list. Used with PermissionsGuard for defense in depth. */
export const Roles = (...roles: UserRole[]) => SetMetadata(ROLES_KEY, roles);
