import type { ComplianceFramework, FindingStatus, Severity } from "../enums.js";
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
  /** Defensive patch sketch. Never an exploit payload. */
  patchSnippet: string | null;
  clusterKey: string | null;
  /** Control mappings for SOC 2, ISO 27001:2022, OWASP ASVS 4.0, and MiCA. */
  complianceMappings: ComplianceMapping[];
}

export interface ComplianceMapping {
  framework: ComplianceFramework;
  controlId: string;
  controlTitle: string;
  rationale: string;
}
