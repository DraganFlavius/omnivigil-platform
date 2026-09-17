import { USER_ROLES, type UserRole } from "./enums.js";

/**
 * Fine-grained permissions. Roles are a convenience grouping, not the authorization primitive.
 * Middleware should check permissions, not hard-code role names at every call site.
 */
export const PERMISSIONS = [
  "tenant:read",
  "tenant:update",
  "tenant:delete",
  "project:create",
  "project:read",
  "project:update",
  "project:delete",
  "asset:create",
  "asset:read",
  "asset:update",
  "asset:delete",
  "scan:create",
  "scan:read",
  "finding:read",
  "finding:update",
  "apikey:create",
  "apikey:revoke",
  "report:create",
  "report:read",
  "audit:read",
  "webhook:manage",
  "alert:manage",
  "settings:update",
  "compliance:export",
] as const;

export type Permission = (typeof PERMISSIONS)[number];

const ALL: Permission[] = [...PERMISSIONS];

const ADMIN: Permission[] = PERMISSIONS.filter(
  (p) => p !== "tenant:delete",
);

const ANALYST: Permission[] = [
  "tenant:read",
  "project:read",
  "asset:read",
  "scan:read",
  "finding:read",
  "finding:update",
  "apikey:create",
  "apikey:revoke",
  "report:create",
  "report:read",
  "compliance:export",
];

const VIEWER: Permission[] = [
  "tenant:read",
  "project:read",
  "asset:read",
  "scan:read",
  "finding:read",
  "report:read",
];

export const ROLE_PERMISSIONS: Record<UserRole, readonly Permission[]> = {
  owner: ALL,
  admin: ADMIN,
  analyst: ANALYST,
  viewer: VIEWER,
};

export function hasPermission(role: UserRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].includes(permission);
}

export function hasAnyRole(role: UserRole, allowed: readonly UserRole[]): boolean {
  return allowed.includes(role);
}

/** Roles that carry a given permission. Used by API route guards. */
export function rolesForPermission(permission: Permission): UserRole[] {
  return USER_ROLES.filter((role) => hasPermission(role, permission));
}

export function assertPermission(role: UserRole, permission: Permission): void {
  if (!hasPermission(role, permission)) {
    throw new Error(`role '${role}' lacks permission '${permission}'`);
  }
}
