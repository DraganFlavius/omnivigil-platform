import type { Severity } from "../enums.js";
import type { AuditFields, TenantScoped } from "./common.js";

export interface AttackPathNode {
  id: string;
  label: string;
  assetId?: string;
  findingId?: string;
}

export interface AttackPathEdge {
  from: string;
  to: string;
  label?: string;
}

/**
 * Directed path an attacker could take across findings. Descriptive only —
 * never an executable exploit chain.
 */
export interface AttackPath extends AuditFields, TenantScoped {
  id: string;
  projectId: string;
  title: string;
  description: string;
  severity: Severity;
  findingIds: string[];
  nodes: AttackPathNode[];
  edges: AttackPathEdge[];
}
