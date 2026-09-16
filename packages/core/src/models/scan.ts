import type { ScanEngine, ScanStatus, WorkflowTrigger } from "../enums.js";
import type { AuditFields, TenantScoped } from "./common.js";

/**
 * Scans are retained for audit. They are not soft-deleted.
 */
export interface Scan extends AuditFields, TenantScoped {
  id: string;
  projectId: string;
  /** Null means every in-scope asset in the project (engine still decides coverage). */
  assetId: string | null;
  engine: ScanEngine;
  status: ScanStatus;
  errorMessage: string | null;
  startedAt: Date | null;
  completedAt: Date | null;
  trigger: WorkflowTrigger;
}
