import type { ReportFormat, ScanEngine, ScanStatus } from "@omnivigil/core";
import type { ActionableFinding, CorrelatedAttackPath, FindingCluster } from "@omnivigil/correlation";

export interface ReportInput {
  title: string;
  tenantName: string;
  projectName: string;
  generatedAt: Date;
  tenantId?: string;
  projectId?: string;
  /** Optional scan identifier used as SARIF automationDetails.id. */
  scanId?: string;
  scanEngine?: ScanEngine;
  scanStatus?: ScanStatus;
  findings: ActionableFinding[];
  clusters: FindingCluster[];
  attackPaths: CorrelatedAttackPath[];
  timeline: Array<{ stage: string; status: string; durationMs: number; detail?: string }>;
}

export interface RenderedReport {
  format: ReportFormat;
  title: string;
  summary: string;
  body: string;
  contentType: string;
}
