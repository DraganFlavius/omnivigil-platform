import type { ComplianceFramework } from "../enums.js";
import type { TenantScoped } from "./common.js";

/** Signed ZIP of owner-only compliance evidence for external auditors. */
export interface EvidencePack extends TenantScoped {
  id: string;
  projectId: string;
  scanId: string | null;
  title: string;
  frameworks: ComplianceFramework[];
  sha256: string;
  hmacSha256: string;
  byteLength: number;
  createdAt: Date;
  createdBy: string | null;
}
