import type { AssetType, FindingLocation, Severity } from "@omnivigil/core";

export const AGENT_NAMES = [
  "StaticAnalyst",
  "SemanticReasoner",
  "AttackerSimulator",
  "BusinessLogicChecker",
] as const;

export type AgentName = (typeof AGENT_NAMES)[number];

export const PIPELINE_PHASES = [
  "preprocess",
  "static_analyst",
  "semantic_reasoner",
  "attacker_simulator",
  "remediation",
  "map",
  "done",
] as const;

export type PipelinePhase = (typeof PIPELINE_PHASES)[number];

export const AI_PROVIDERS = ["openai", "anthropic", "local", "mock"] as const;
export type AiProviderName = (typeof AI_PROVIDERS)[number];

export interface RawFinding {
  key?: string;
  detectorId: string;
  engine: "blockchain" | "traditional";
  engines?: string[];
  title: string;
  description: string;
  severity: Severity;
  /** Integer 0–100 (core Finding.confidence). */
  confidence: number;
  cweIds: string[];
  swcIds?: string[];
  owaspCategories?: string[];
  location: FindingLocation;
  impact: string;
  recommendation: string;
  references?: string[];
  evidence?: Record<string, unknown>;
  falsePositiveProbability: number;
  assetId: string;
  assetName: string;
  assetType: AssetType;
  environment?: "production" | "staging" | "development";
}

export interface ScanTask {
  scanId: string;
  projectName?: string;
  findings: RawFinding[];
  /** Inline sources keyed by relative path. Scrubbed before any LLM call. */
  sources?: Record<string, string>;
  documentation?: string;
}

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

export interface RefinedAttackPath {
  title: string;
  description: string;
  severity: Severity;
  findingKeys: string[];
  nodes: AttackPathNode[];
  edges: AttackPathEdge[];
}

export type FindingDisposition = "keep" | "false_positive" | "dropped_noise";

export interface RefinedFinding extends RawFinding {
  key: string;
  /** 0.0–1.0 (SemanticReasoner). Mapped to `confidence` 0–100 for @omnivigil/core. */
  confidenceScore: number;
  /** Unified-diff defensive patch. Alias of Finding.patchSnippet. */
  remediationPatch: string | null;
  patchSnippet: string | null;
  attackPathEdges: AttackPathEdge[];
  ownerAction: string;
  disposition: FindingDisposition;
  reasoning: string;
  clusterKey: string;
}

export interface AgentAuditEvent {
  at: string;
  scanId: string;
  agent: AgentName;
  decision: string;
  findingKey?: string;
  reasoning: string;
  tokensIn: number;
  tokensOut: number;
  model: string;
  provider: string;
}

export interface RefinementResult {
  scanId: string;
  findings: RefinedFinding[];
  dropped: Array<{ key: string; reason: string }>;
  attackPaths: RefinedAttackPath[];
  audit: AgentAuditEvent[];
  tokensIn: number;
  tokensOut: number;
  phases: PipelinePhase[];
}

export interface LlmUsage {
  tokensIn: number;
  tokensOut: number;
  model: string;
  provider: string;
}

export interface StructuredCompletionRequest<T> {
  agent: AgentName;
  systemPrompt: string;
  userPayload: unknown;
  schema: { parse: (data: unknown) => T };
}

export interface LLMProvider {
  readonly name: AiProviderName;
  completeStructured<T>(request: StructuredCompletionRequest<T>): Promise<{ value: T; usage: LlmUsage }>;
}
