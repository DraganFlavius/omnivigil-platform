import type { UserRole, UserStatus } from "../enums.js";
import type { AuditFields, SoftDeletable, TenantScoped } from "./common.js";

export interface User extends AuditFields, SoftDeletable, TenantScoped {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  status: UserStatus;
  /** Password hash is persistence-only and must never appear in API responses. */
  passwordHash?: never;
}

export interface TenantMembership {
  id: string;
  userId: string;
  tenantId: string;
  role: UserRole;
  createdAt: Date;
  tenantName?: string;
  tenantSlug?: string;
}

export interface AuthenticatedPrincipal extends TenantScoped {
  userId: string;
  email: string;
  name: string;
  role: UserRole;
  authMethod: "jwt" | "api_key" | "oidc" | "saml";
  /** JWT session id. Present for cookie/Bearer JWT auth; used to revoke on logout/renew. */
  jti?: string;
}
