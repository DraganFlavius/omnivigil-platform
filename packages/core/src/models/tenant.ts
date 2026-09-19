import type { TenantStatus } from "../enums.js";
import type { AuditFields, SoftDeletable } from "./common.js";

export interface Tenant extends AuditFields, SoftDeletable {
  id: string;
  name: string;
  slug: string;
  status: TenantStatus;
  /** Findings/scans older than this many days may be purged (audit log is retained). */
  retentionDays: number;
  ssoConfig: SsoConfig | null;
  /** Non-null marks a 14-day pilot; null means no pilot quota. */
  pilotEndsAt: Date | null;
  /** Set when status becomes suspended; null when active. */
  suspendedAt: Date | null;
}

export interface SsoConfig {
  provider: "none" | "oidc" | "saml";
  oidcIssuer?: string;
  oidcClientId?: string;
  oidcAudience?: string;
  samlEntityId?: string;
  samlMetadataUrl?: string;
  samlAcsPath?: string;
}
