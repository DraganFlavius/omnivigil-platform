import type { ReportFormat } from "@omnivigil/core";
import type { ActionableFinding, CorrelatedAttackPath, FindingCluster } from "@omnivigil/correlation";

export interface ReportInput {
  title: string;
  tenantName: string;
  projectName: string;
  generatedAt: Date;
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
