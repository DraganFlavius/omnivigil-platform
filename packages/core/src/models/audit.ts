import type { AuditAction } from "../enums.js";
import type { TenantScoped } from "./common.js";

/** Append-only. Updates and deletes are rejected at the database. */
export interface AuditEvent extends TenantScoped {
  id: string;
  actorUserId: string | null;
  action: AuditAction | string;
  entityType: string;
  entityId: string | null;
  metadata: Record<string, unknown>;
  createdAt: Date;
}
