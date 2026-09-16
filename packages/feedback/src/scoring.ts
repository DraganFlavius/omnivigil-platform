import type { FeedbackDecision, FindingStatus } from "@omnivigil/core";

export const DECISION_TO_STATUS: Record<FeedbackDecision, FindingStatus> = {
  confirm: "confirmed",
  false_positive: "false_positive",
  mitigated: "remediated",
};

export interface DetectorPrior {
  detectorId: string;
  confirmations: number;
  falsePositives: number;
  mitigations: number;
}

export interface ScoreAdjustment {
  confidence: number;
  falsePositiveProbability: number;
}

export function applyFeedbackToScores(
  current: ScoreAdjustment,
  decision: FeedbackDecision,
): ScoreAdjustment {
  if (decision === "confirm") {
    return {
      confidence: Math.min(99, current.confidence + 8),
      falsePositiveProbability: Math.max(1, current.falsePositiveProbability - 10),
    };
  }
  if (decision === "false_positive") {
    return {
      confidence: Math.max(5, current.confidence - 20),
      falsePositiveProbability: Math.min(95, current.falsePositiveProbability + 35),
    };
  }
  return {
    confidence: current.confidence,
    falsePositiveProbability: Math.max(1, current.falsePositiveProbability - 5),
  };
}

export function priorAdjustment(prior: DetectorPrior | undefined, current: ScoreAdjustment): ScoreAdjustment {
  if (!prior) return current;
  const n = prior.confirmations + prior.falsePositives + prior.mitigations;
  if (n < 3) return current;
  const fpRate = prior.falsePositives / n;
  const confirmRate = prior.confirmations / n;
  return {
    confidence: clamp(current.confidence + Math.round((confirmRate - 0.5) * 12), 1, 99),
    falsePositiveProbability: clamp(current.falsePositiveProbability + Math.round(fpRate * 20), 1, 95),
  };
}

function clamp(n: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, n));
}
