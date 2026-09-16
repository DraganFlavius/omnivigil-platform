import type { ReportFormat, ReportStatus } from "../enums.js";
import type { AuditFields, SoftDeletable, TenantScoped } from "./common.js";

/**
 * Owner-facing report. Distribution outside the tenant is a product-level
 * policy decision and is not implemented in the foundation.
 */
export interface Report extends AuditFields, SoftDeletable, TenantScoped {
  id: string;
  projectId: string;
  scanId: string | null;
  title: string;
  summary: string | null;
  status: ReportStatus;
  format: ReportFormat;
  storageUri: string | null;
  /** Generated document (text, CSV, SARIF JSON, or base64 PDF). Tenant-scoped. */
  body: string | null;
}
