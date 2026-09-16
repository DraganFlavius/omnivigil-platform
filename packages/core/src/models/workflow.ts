import type { WorkflowStage, WorkflowTrigger } from "../enums.js";
import type { TenantScoped } from "./common.js";

export interface WorkflowStageReport {
  status: "completed" | "skipped" | "failed";
  durationMs: number;
  detail?: string;
}

export interface WorkflowRun extends TenantScoped {
  id: string;
  projectId: string;
  scanId: string;
  trigger: WorkflowTrigger;
  status: "queued" | "running" | "completed" | "failed";
  stages: Partial<Record<WorkflowStage, WorkflowStageReport>>;
  errorMessage: string | null;
  startedAt: Date | null;
  completedAt: Date | null;
  createdAt: Date;
  createdBy: string | null;
}
