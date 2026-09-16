import type { RemediationStatus } from "../enums.js";
import type { AuditFields, SoftDeletable, TenantScoped } from "./common.js";

export interface Remediation extends AuditFields, SoftDeletable, TenantScoped {
  id: string;
  findingId: string;
  status: RemediationStatus;
  summary: string;
  ownerUserId: string | null;
  dueAt: Date | null;
  completedAt: Date | null;
}
