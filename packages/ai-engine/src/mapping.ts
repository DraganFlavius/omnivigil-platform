import {
  computePriorityScore,
  criticalityFromAsset,
  exploitabilityFromConfidence,
  impactFromSeverity,
  type AttackPathEdge,
} from "@omnivigil/core";
import { clusterKeyFor, sanitizePatch, scoreToConfidence } from "./keys.js";
import type { RefinedFinding, RawFinding } from "./types.js";

export interface FindingEnrichment {
  confidenceScore: number;
  confidence: number;
  remediationPatch: string | null;
  patchSnippet: string | null;
  attackPathEdges: AttackPathEdge[];
  ownerAction: string;
  falsePositiveProbability: number;
  exploitability: number;
  impactScore: number;
  assetCriticality: number;
  priorityScore: number;
  clusterKey: string;
}

export function toFindingEnrichment(finding: RefinedFinding): FindingEnrichment {
  const exploitability = exploitabilityFromConfidence(finding.confidence);
  const impactScore = impactFromSeverity(finding.severity);
  const assetCriticality = criticalityFromAsset(finding.assetType, finding.environment);
  return {
    confidenceScore: finding.confidenceScore,
    confidence: finding.confidence,
    remediationPatch: finding.remediationPatch,
    patchSnippet: finding.patchSnippet,
    attackPathEdges: finding.attackPathEdges,
    ownerAction: finding.ownerAction,
    falsePositiveProbability: finding.falsePositiveProbability,
    exploitability,
    impactScore,
    assetCriticality,
    priorityScore: computePriorityScore(exploitability, impactScore, assetCriticality),
    clusterKey: finding.clusterKey,
  };
}

export function applySemantic(
  finding: RawFinding & { key: string },
  confidenceScore: number,
  falsePositive: boolean,
  reasoning: string,
): Pick<RefinedFinding, "confidenceScore" | "confidence" | "falsePositiveProbability" | "reasoning" | "disposition"> {
  const score = Math.max(0, Math.min(1, confidenceScore));
  return {
    confidenceScore: score,
    confidence: scoreToConfidence(score),
    falsePositiveProbability: falsePositive ? Math.max(finding.falsePositiveProbability, 70) : finding.falsePositiveProbability,
    reasoning,
    disposition: falsePositive ? "false_positive" : "keep",
  };
}

export function applyRemediation(
  patch: string | null,
  ownerSteps: string[],
): Pick<RefinedFinding, "remediationPatch" | "patchSnippet" | "ownerAction"> {
  const clean = sanitizePatch(patch);
  return {
    remediationPatch: clean,
    patchSnippet: clean,
    ownerAction: ownerSteps.map((step, index) => `${index + 1}. ${step}`).join(" "),
  };
}

export function withCluster(finding: RawFinding & { key: string }, cluster?: string): string {
  return cluster ?? clusterKeyFor(finding);
}
