import type { Asset, ScanEngine, WorkflowStage, WorkflowStageReport, WorkflowTrigger } from "@omnivigil/core";
import type { ActionableFinding, CorrelatedAttackPath, CorrelationResult, NormalizedFinding } from "@omnivigil/correlation";
import type { RenderedReport } from "@omnivigil/reporting";

export interface EngineDraft {
  detectorId: string;
  title: string;
  description: string;
  severity: NormalizedFinding["severity"];
  confidence: number;
  cweIds: string[];
  swcIds: string[];
  owaspCategories: string[];
  location: NormalizedFinding["location"];
  impact: string;
  recommendation: string;
  references: string[];
  evidence: Record<string, unknown>;
  falsePositiveProbability: number;
  engines?: string[];
}

export interface EnginePathDraft {
  title: string;
  description: string;
  severity: NormalizedFinding["severity"];
  detectorIds: string[];
  nodes: { id: string; label: string; assetId?: string }[];
  edges: { from: string; to: string; label?: string }[];
}

export interface EngineJobResult {
  engine: "blockchain" | "traditional";
  asset: Asset;
  findings: EngineDraft[];
  attackPaths: EnginePathDraft[];
}

export interface WorkflowInput {
  tenantName: string;
  projectName: string;
  engine: ScanEngine;
  trigger: WorkflowTrigger;
  assets: Asset[];
  scanBlockchain: (asset: Asset) => Promise<EngineJobResult>;
  scanTraditional: (asset: Asset) => Promise<EngineJobResult>;
  workerConcurrency?: number;
  detectorPriors?: import("@omnivigil/feedback").DetectorPrior[] | Map<string, import("@omnivigil/feedback").DetectorPrior>;
  /** Optional injected AI refinement pipeline. Defaults to `createRefinementPipeline()`. */
  refinementPipeline?: import("@omnivigil/ai-engine").RefinementPipeline;
}

export interface WorkflowOutput {
  stages: Partial<Record<WorkflowStage, WorkflowStageReport>>;
  correlation: CorrelationResult;
  report: RenderedReport;
  findings: ActionableFinding[];
  attackPaths: CorrelatedAttackPath[];
  observability: {
    aiTokens: number;
    aiDurationMs: number;
    agents: Array<{ name: string; tokens: number; durationSec: number }>;
  };
}
