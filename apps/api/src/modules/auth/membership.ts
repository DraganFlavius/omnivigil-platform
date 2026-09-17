import type { UserRole } from "@omnivigil/core";

export function roleForTenant(
  memberships: Array<{ tenantId: string; role: UserRole }>,
  tenantId: string,
): UserRole | undefined {
  return memberships.find((row) => row.tenantId === tenantId)?.role;
}

export const DEFAULT_API_KEY_SCOPES = ["scan:create", "scan:read", "finding:read"] as const;
