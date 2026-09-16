import { SetMetadata } from "@nestjs/common";
import type { Permission } from "@omnivigil/core";

export const PERMISSION_KEY = "omnivigil:permission";

export const RequirePermission = (permission: Permission) =>
  SetMetadata(PERMISSION_KEY, permission);
