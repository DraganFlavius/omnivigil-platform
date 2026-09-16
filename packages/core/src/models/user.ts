import type { UserRole } from "../enums.js";
import type { AuditFields, SoftDeletable, TenantScoped } from "./common.js";

export interface User extends AuditFields, SoftDeletable, TenantScoped {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  /** Password hash is persistence-only and must never appear in API responses. */
  passwordHash?: never;
}

export interface AuthenticatedPrincipal extends TenantScoped {
  userId: string;
  email: string;
  name: string;
  role: UserRole;
  authMethod: "jwt" | "api_key" | "oidc" | "saml";
}
