import type { Asset, AttackPath, Finding, Project, Scan, Tenant, TenantDestination, Watch } from "@omnivigil/core";

export type Jsonify<T> = T extends Date
  ? string
  : T extends Array<infer U>
    ? Jsonify<U>[]
    : T extends object
      ? { [K in keyof T]: Jsonify<T[K]> }
      : T;

export type ApiFinding = Jsonify<Finding>;
export type ApiScan = Jsonify<Scan>;
export type ApiProject = Jsonify<Project>;
export type ApiAsset = Jsonify<Asset>;
export type ApiAttackPath = Jsonify<AttackPath>;
export type ApiTenant = Jsonify<Tenant>;
export type ApiWatch = Jsonify<Watch>;
export type ApiDestination = Jsonify<TenantDestination>;

export interface WorkerMeta {
  alive: boolean;
  lastHeartbeatAt: string | null;
  inFlight: number;
  queuedCount: number;
}

export interface MetaFlags {
  allowUnverifiedAssets: boolean;
}

export interface Paginated<T> {
  items: T[];
  page: number;
  pageSize: number;
  total: number;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface DashboardPayload {
  projectId: string | null;
  scanId: string | null;
  findingCount: number;
  openCount: number;
  severity: SeverityCounts;
  averageConfidence: number;
  averageConfidenceScore: number;
  priorityBuckets: { urgent: number; scheduled: number; backlog: number };
  scans: ApiScan[];
  attackPaths: ApiAttackPath[];
  timeline: Array<{
    id: string;
    scanId: string;
    trigger: string;
    status: string;
    stages: Record<string, { status: string; durationMs: number; detail?: string }>;
    startedAt: string | null;
    completedAt: string | null;
  }>;
  ethicalConstraints: {
    reportToOwnerOnly: boolean;
    generateExploits: boolean;
    executeExploits: boolean;
  };
}
