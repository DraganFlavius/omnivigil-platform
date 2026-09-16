import type { FeedbackDecision, FindingStatus } from "@omnivigil/core";
import { toTrainingExample, type TrainingExample } from "./dataset.js";
import { applyFeedbackToScores, DECISION_TO_STATUS, type DetectorPrior } from "./scoring.js";
import type { AssetType, Severity } from "@omnivigil/core";

export interface FeedbackIngestInput {
  findingId: string;
  detectorId: string;
  assetType: AssetType;
  severity: Severity;
  confidence: number;
  falsePositiveProbability: number;
  status: FindingStatus;
  cweIds: string[];
  locationKind: "source" | "contract";
  decision: FeedbackDecision;
  note?: string;
}

export interface FeedbackIngestResult {
  nextStatus: FindingStatus;
  confidence: number;
  falsePositiveProbability: number;
  example: TrainingExample;
}

export function ingestFeedback(input: FeedbackIngestInput): FeedbackIngestResult {
  const scores = applyFeedbackToScores(
    { confidence: input.confidence, falsePositiveProbability: input.falsePositiveProbability },
    input.decision,
  );
  return {
    nextStatus: DECISION_TO_STATUS[input.decision],
    confidence: scores.confidence,
    falsePositiveProbability: scores.falsePositiveProbability,
    example: toTrainingExample({
      detectorId: input.detectorId,
      assetType: input.assetType,
      severity: input.severity,
      confidence: scores.confidence,
      falsePositiveProbability: scores.falsePositiveProbability,
      cweIds: input.cweIds,
      locationKind: input.locationKind,
      decision: input.decision,
    }),
  };
}

export function aggregatePriors(
  events: Array<{ detectorId: string; decision: FeedbackDecision }>,
): Map<string, DetectorPrior> {
  const map = new Map<string, DetectorPrior>();
  for (const event of events) {
    const prior = map.get(event.detectorId) ?? {
      detectorId: event.detectorId,
      confirmations: 0,
      falsePositives: 0,
      mitigations: 0,
    };
    if (event.decision === "confirm") prior.confirmations += 1;
    else if (event.decision === "false_positive") prior.falsePositives += 1;
    else prior.mitigations += 1;
    map.set(event.detectorId, prior);
  }
  return map;
}
