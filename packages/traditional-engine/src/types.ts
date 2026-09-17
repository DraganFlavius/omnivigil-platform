import type { AssetType, FindingEvidence, FindingLocation, Severity } from "@omnivigil/core";

export const TRADITIONAL_ASSET_TYPES = [
  "web_app",
  "api",
  "repository",
  "infrastructure",
] as const;
export type TraditionalAssetType = (typeof TRADITIONAL_ASSET_TYPES)[number];

export type TraditionalEngineId =
  | "omnivigil-sast"
  | "omnivigil-sca"
  | "omnivigil-api"
  | "omnivigil-iac"
  | "omnivigil-dast"
  | "omnivigil-iast"
  | "omnivigil-ai"
  | "omnivigil-graph"
  | "semgrep"
  | "codeql"
  | "osv"
  | "trivy"
  | "checkov"
  | "nuclei"
  | "zap";

export type SourceLanguage =
  | "javascript"
  | "typescript"
  | "python"
  | "go"
  | "java"
  | "dockerfile"
  | "kubernetes"
  | "terraform"
  | "openapi"
  | "graphql"
  | "manifest"
  | "unknown";

export interface SourceFile {
  path: string;
  content: string;
}

export interface RelatedContractRef {
  name: string;
  address: string;
  chainId: number;
}

export interface RelatedBlockchainFinding {
  title: string;
  severity: Severity;
  detectorId?: string;
  assetName?: string;
}

export interface TraditionalScanInput {
  asset: {
    id?: string;
    name: string;
    type: TraditionalAssetType;
    baseUrl?: string;
    environment?: "production" | "staging" | "development";
  };
  sources?: SourceFile[];
  openApi?: string;
  graphqlSdl?: string;
  userStories?: string;
  documentation?: string;
  relatedContracts?: RelatedContractRef[];
  relatedBlockchainFindings?: RelatedBlockchainFinding[];
}

export interface EngineFindingDraft {
  detectorId: string;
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
  evidence: FindingEvidence;
  falsePositiveProbability: number;
  engines: TraditionalEngineId[];
}

export interface EngineAttackPath {
  title: string;
  description: string;
  severity: Severity;
  detectorIds: string[];
  nodes: { id: string; label: string; assetId?: string }[];
  edges: { from: string; to: string; label?: string }[];
}

export interface StageReport {
  status: "completed" | "skipped" | "failed";
  durationMs: number;
  detail?: string;
}

export interface TraditionalScanResult {
  engine: "traditional";
  findings: EngineFindingDraft[];
  attackPaths: EngineAttackPath[];
  languages: SourceLanguage[];
  metadata: {
    stages: Record<string, StageReport>;
    toolsAvailable: Record<string, boolean>;
    assetType: TraditionalAssetType | AssetType;
    ethicalConstraints: {
      reportToOwnerOnly: true;
      generateExploits: false;
      executeExploits: false;
    };
  };
}

export interface ToolRunResult {
  available: boolean;
  findings: EngineFindingDraft[];
  rawSummary?: string;
  detail?: string;
}

export interface ExternalToolAdapter {
  name: TraditionalEngineId;
  run(input: TraditionalScanInput): Promise<ToolRunResult>;
}

export interface Hit {
  detectorId: string;
  filePath: string;
  startLine: number;
  endLine: number;
  snippet: string;
  detail?: string;
  engines?: TraditionalEngineId[];
  parser?: "ts-ast" | "regex-fallback";
  confidence?: number;
}
