import type { AssetType, ComplianceFramework, FindingEngine, FindingStatus, Severity } from "../enums.js";
import type { AttackPathEdge } from "./attack-path.js";
import type { AuditFields, TenantScoped } from "./common.js";

export interface SourceLocation {
  kind: "source";
  filePath: string;
  startLine: number;
  endLine: number;
}

export interface ContractLocation {
  kind: "contract";
  chainId: number;
  address: string;
  functionSelector?: string;
}

export type FindingLocation = SourceLocation | ContractLocation;

/**
 * Evidence is structured JSON produced by a scanner. The control plane stores it
 * opaquely besides light size limits; engines own the schema per finding type.
 */
export type FindingEvidence = Record<string, unknown>;

/** Hosting asset summary joined by the control plane for presentation and reporting. */
export interface FindingAssetSummary {
  id: string;
  name: string;
  type: AssetType;
}

/**
 * Finding is the product's critical record. It is tenant-scoped, never includes
 * exploit payloads, and is reported only to the owning tenant.
 */
export interface Finding extends AuditFields, TenantScoped {
  id: string;
  projectId: string;
  assetId: string;
  scanId: string;
  title: string;
  description: string;
  severity: Severity;
  /** Integer 0–100. */
  confidence: number;
  /**
   * AI confidence 0.0–1.0. Control plane derives this as `confidence / 100`
   * (or evidence.confidenceScore when present).
   */
  confidenceScore?: number;
  cweIds: string[];
  swcIds: string[];
  owaspCategories: string[];
  location: FindingLocation;
  impact: string;
  recommendation: string;
  references: string[];
  evidence: FindingEvidence;
  /** Integer 0–100. */
  falsePositiveProbability: number;
  status: FindingStatus;
  ackedAt: Date | null;
  ackedBy: string | null;
  /** Last transition reason. Max 500 characters. */
  statusReason: string | null;
  statusChangedAt: Date | null;
  statusChangedBy: string | null;
  /** Integer 1–10. Likelihood a competent attacker can use the weakness. */
  exploitability: number;
  /** Integer 1–10. Business/technical blast radius. */
  impactScore: number;
  /** Integer 1–10. Sensitivity of the hosting asset. */
  assetCriticality: number;
  /**
   * Integer 0–100.
   * `priorityScore = round((exploitability × impactScore × assetCriticality) / 10)` (minimum 1)
   */
  priorityScore: number;
  /** Owner-facing action. Never an exploit payload. */
  ownerAction: string;
  /** Defensive patch sketch / unified diff. Never an exploit payload. Alias of AI `remediationPatch`. */
  patchSnippet: string | null;
  /**
   * Directed owner-only exploit narrative. Never an executable payload.
   * Sourced from `evidence.attackPathEdges` and/or related AttackPath rows.
   */
  attackPathEdges?: AttackPathEdge[];
  /** Present when the API joins the hosting asset. */
  asset?: FindingAssetSummary;
  clusterKey: string | null;
  /** Control mappings for SOC 2, ISO 27001:2022, OWASP ASVS 4.0, and MiCA. */
  complianceMappings: ComplianceMapping[];
  engine: FindingEngine;
  detectorId: string;
  detectorVersion: string;
  fingerprint: string;
  chainId: number | null;
  selector: string | null;
  functionName: string | null;
  firstSeenScanId: string;
  lastSeenScanId: string;
  consensusCount: number;
  enginesAgreeing: string[];
}

export interface ComplianceMapping {
  framework: ComplianceFramework;
  controlId: string;
  controlTitle: string;
  rationale: string;
}
