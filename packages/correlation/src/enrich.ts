import {
  computePriorityScore,
  criticalityFromAsset,
  exploitabilityFromConfidence,
  impactFromSeverity,
} from "@omnivigil/core";
import { clusterKey } from "./fingerprint.js";
import type { ActionableFinding, NormalizedFinding } from "./types.js";

export function enrichFinding(finding: NormalizedFinding, ownerAction: string, patchSnippet: string | null): ActionableFinding {
  const exploitability = exploitabilityFromConfidence(finding.confidence);
  const impactScore = impactFromSeverity(finding.severity);
  const assetCriticality = criticalityFromAsset(finding.assetType, finding.environment);
  return {
    ...finding,
    exploitability,
    impactScore,
    assetCriticality,
    priorityScore: computePriorityScore(exploitability, impactScore, assetCriticality),
    ownerAction,
    patchSnippet,
    clusterKey: clusterKey(finding),
  };
}
