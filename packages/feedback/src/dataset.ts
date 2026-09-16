import type { AssetType, FeedbackDecision, Severity } from "@omnivigil/core";

/**
 * Feature record prepared for future supervised learning. No source snippets
 * that could reconstruct an exploit payload are stored.
 */
export interface TrainingExample {
  schemaVersion: 1;
  detectorId: string;
  assetType: AssetType;
  severity: Severity;
  confidence: number;
  falsePositiveProbability: number;
  cweIds: string[];
  locationKind: "source" | "contract";
  decision: FeedbackDecision;
  features: {
    confidence: number;
    fp: number;
    severityRank: number;
    cweCount: number;
    isContract: number;
  };
  labeledAt: string;
}

export function toTrainingExample(input: {
  detectorId: string;
  assetType: AssetType;
  severity: Severity;
  confidence: number;
  falsePositiveProbability: number;
  cweIds: string[];
  locationKind: "source" | "contract";
  decision: FeedbackDecision;
  labeledAt?: Date;
}): TrainingExample {
  const rank = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[input.severity];
  return {
    schemaVersion: 1,
    detectorId: input.detectorId,
    assetType: input.assetType,
    severity: input.severity,
    confidence: input.confidence,
    falsePositiveProbability: input.falsePositiveProbability,
    cweIds: input.cweIds,
    locationKind: input.locationKind,
    decision: input.decision,
    features: {
      confidence: input.confidence / 100,
      fp: input.falsePositiveProbability / 100,
      severityRank: rank / 5,
      cweCount: Math.min(1, input.cweIds.length / 4),
      isContract: input.locationKind === "contract" ? 1 : 0,
    },
    labeledAt: (input.labeledAt ?? new Date()).toISOString(),
  };
}

export function toJsonl(examples: TrainingExample[]): string {
  return examples.map((e) => JSON.stringify(e)).join("\n");
}
