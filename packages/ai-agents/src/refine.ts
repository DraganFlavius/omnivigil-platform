import type { NormalizedFinding } from "@omnivigil/correlation";
import { ownerActionFor, patchFor } from "./patches.js";
import { priorAdjustment, type DetectorPrior } from "@omnivigil/feedback";

export interface AgentRefinement {
  ownerAction: string;
  patchSnippet: string | null;
  confidence: number;
  falsePositiveProbability: number;
  notes: string[];
}

export function confidenceAdjuster(finding: NormalizedFinding): number {
  let score = finding.confidence;
  if ((finding.engines.length ?? 1) > 1) score = Math.min(99, score + 8);
  if (finding.severity === "info") score = Math.min(score, 70);
  return score;
}

export function falsePositiveFilter(finding: NormalizedFinding): number {
  let fp = finding.falsePositiveProbability;
  if (finding.detectorId === "dast-coverage-gap") fp = Math.max(fp, 5);
  if (finding.confidence >= 85) fp = Math.min(fp, 12);
  if (/test|spec|fixture/i.test(finding.location.kind === "source" ? finding.location.filePath : "")) {
    fp = Math.min(90, fp + 25);
  }
  return fp;
}

export function businessImpactContextualizer(finding: NormalizedFinding): string {
  if (finding.assetType === "contract") {
    return " Smart-contract impact can include irreversible fund loss; treat as production-critical.";
  }
  if (finding.environment === "production" && finding.assetType === "web_app") {
    return " Production web impact includes account takeover and data exposure for customers.";
  }
  return " Confirm blast radius with the asset owner before changing status.";
}

export function refineFinding(
  finding: NormalizedFinding,
  priors?: Map<string, DetectorPrior>,
): AgentRefinement {
  const notes = ["StaticAnalyst", "SemanticReasoner", "RemediationDrafter", "BusinessImpactContextualizer"];
  const patch = patchFor(finding.detectorId);
  const ownerAction = ownerActionFor(finding.detectorId, finding.recommendation) + businessImpactContextualizer(finding);
  const scored = priorAdjustment(priors?.get(finding.detectorId), {
    confidence: confidenceAdjuster(finding),
    falsePositiveProbability: falsePositiveFilter(finding),
  });
  return {
    ownerAction,
    patchSnippet: patch,
    confidence: scored.confidence,
    falsePositiveProbability: scored.falsePositiveProbability,
    notes,
  };
}

export const PACKAGE_ID = "ai-agents" as const;
export const PACKAGE_IMPLEMENTED = true;

export const BLOCKCHAIN_AGENTS = [
  "StaticAnalyst",
  "SemanticReasoner",
  "AttackerSimulator",
  "BusinessLogicChecker",
] as const;

export const TRADITIONAL_AGENTS = BLOCKCHAIN_AGENTS;

export const ORCHESTRATOR_AGENTS = [
  "ConfidenceAdjuster",
  "FalsePositiveFilter",
  "RemediationDrafter",
  "BusinessImpactContextualizer",
] as const;
