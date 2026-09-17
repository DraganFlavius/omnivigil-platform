import type { AssetType, ComplianceMapping, FindingLocation, FindingStatus, Severity } from "@omnivigil/core";

export type EngineFamily = "blockchain" | "traditional";

export interface NormalizedFinding {
  detectorId: string;
  engine: EngineFamily;
  engines: string[];
  title: string;
  description: string;
  severity: Severity;
  confidence: number;
  cweIds: string[];
  swcIds: string[];
  owaspCategories: string[];
  location: FindingLocation;
  impact: string;
  recommendation: string;
  references: string[];
  evidence: Record<string, unknown>;
  falsePositiveProbability: number;
  assetId: string;
  assetName: string;
  assetType: AssetType;
  environment?: "production" | "staging" | "development";
}

export interface FindingCluster {
  key: string;
  title: string;
  detectorIds: string[];
  findingIndexes: number[];
  engines: EngineFamily[];
  cweIds: string[];
  severity: Severity;
}

export interface CorrelatedAttackPath {
  title: string;
  description: string;
  severity: Severity;
  detectorIds: string[];
  nodes: { id: string; label: string; assetId?: string }[];
  edges: { from: string; to: string; label?: string }[];
}

export interface ActionableFinding extends NormalizedFinding {
  exploitability: number;
  impactScore: number;
  assetCriticality: number;
  priorityScore: number;
  ownerAction: string;
  patchSnippet: string | null;
  clusterKey: string;
  complianceMappings?: ComplianceMapping[];
  /** Persisted finding identity. Optional on engine drafts before ingest. */
  fingerprint?: string;
  detectorVersion?: string;
  parser?: string;
  status?: FindingStatus;
  scanId?: string;
  firstSeenScanId?: string;
  lastSeenScanId?: string;
  consensusCount?: number;
}

export interface CorrelationResult {
  findings: ActionableFinding[];
  clusters: FindingCluster[];
  attackPaths: CorrelatedAttackPath[];
}
